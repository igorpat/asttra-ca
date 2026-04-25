#!/bin/bash

exec &> /var/log/pkispawn.log

usage() {
printf "%s - настройка astra-ca\n" ${0##*/}
printf "Использование: %s [<ключи>]\n" ${0##*/}
printf "Ключи:\n"
printf " -h, --help            Вывести этоу справку\n"
printf " -s <SUBSYSTEM>        Название подсистемы (CA, KRA, OCSP, TKS, или TPS)\n"
printf " -f <file>             Полный путь к конфигурационному файлу\n"
#printf " -v, --verbose         Run in verbose mode\n"
printf " --debug               Run in debug mode\n"
#printf " --precheck            Execute pre-checks and exit\n"
#printf " --skip-configuration  skip configuration step\n"
#printf " --skip-installation   skip installation step\n"
#printf " --enforce-hostname    enforce strict hostname/FQDN checks\n"
#printf " --with-maven-deps     Install Maven dependencies\n"
}

echo "================================="
echo "$@"
echo "================================="

while [ -n "$1" ]; do
  case "${1}" in
    --help | -h)
        usage
        exit 0
        ;;
    -s)
        SUBSYSTEM=${2}
        ;;
    -f)
        CONFIG=${2}
        ;;
    --debug)
        DEBUG=true
  esac
  shift
done

${DEBUG} && {
    echo debug=${DEBUG}
    echo subsystem=${SUBSYSTEM}
    echo config=${CONFIG}
}

case ${SUBSYSTEM} in
    KRA | CA | OCSP | TKS | TPS) : ;;
    *) echo "!! Subsystem ${SUBSYSTEM} no valid"; exit 1;;
esac

if [[ -f ${CONFIG} ]]; then
    cp ${CONFIG} /etc/pki/astra-ca/$(basename ${CONFIG})_${SUBSYSTEM}.ini
    config=/etc/pki/astra-ca/$(basename ${CONFIG})_${SUBSYSTEM}.ini
    echo config file: ${CONFIG}
else
    config=/etc/pki/astra-ca/default_${SUBSYSTEM}.ini
fi
# втащить конфиг в переменные окружения
source <(grep = ${CONFIG} | sed 's/ *= */="/' | sed 's/$/"/')

#-------------CA-------------
if [[ "${SUBSYSTEM}" == "CA" ]] ; then

${DEBUG} && {
  echo "-------------"
  echo "   NSS DB"
  echo "-------------"
}

mkdir -v -p /etc/pki/astra-ca/nssdb
#cat /dev/urandom | tr -dc A-Za-z0-9 | head -c20 > /etc/pki/astra-ca/nssdb/pwdfile.txt
grep internal /etc/pki/pki-tomcat/password.conf | cut -d = -f 2 > /etc/pki/astra-ca/nssdb/pwdfile.txt
certutil -N -d /etc/pki/astra-ca/nssdb -f /etc/pki/astra-ca/nssdb/pwdfile.txt
cat /dev/urandom | tr -dc A-Za-z0-9 | head -c20 > /etc/pki/astra-ca/nssdb/noisefile.txt
echo $pki_ds_password > /etc/pki/astra-ca/ldap_pass.conf && chmod /etc/pki/astra-ca/ldap_pass.conf
chown -R www-data:www-data /etc/pki/astra-ca
sudo ln -s /etc/pki/astra-ca/nssdb /etc/pki/pki-tomcat/alias




echo "->" $?

${DEBUG} && {
echo "--------------"
echo "   LDAP DB"
echo "--------------"
echo pki_ds_base_dn: $pki_ds_base_dn # o=ipaca
echo pki_ds_bind_dn: $pki_ds_bind_dn # cn=Directory Manager
echo pki_ds_password: $pki_ds_password # 1..8
}

ldbm $pki_ds_base_dn "$pki_ds_bind_dn" $pki_ds_password
echo "ldbm ->" $?

ldapadd -v -D "$pki_ds_bind_dn" -w $pki_ds_password -f /etc/pki/schema.ldif
echo "ldapadd schema.ldif ->" $?

sed -e "s/{rootSuffix}/$pki_ds_base_dn/g" /etc/pki/db.ldif | ldapadd -v -D "$pki_ds_bind_dn" -w $pki_ds_password
echo "ldapadd db.ldif ->" $?

sed -e "s/{rootSuffix}/$pki_ds_base_dn/g" /etc/pki/acl.ldif | ldapadd -v -D "$pki_ds_bind_dn" -w $pki_ds_password
echo "ldapadd acl.ldif ->" $?

realm=${pki_dns_domainname^^}
systemctl start dirsrv@${realm/./-}
echo "systemctl start dirsrv@${realm/./-} -> $?"
systemctl enable dirsrv@${realm/./-}

CA_SKID="0x$(echo $pki_ca_signing_subject_dn | sha1sum | cut -d' ' -f1)"
OCSP=$pki_default_ocsp_uri

${DEBUG} && {
echo "---------------------------------------------"
echo "Выпуск Self Signed CA Signing Certificate"
echo "---------------------------------------------"
echo CA_CKID=$CA_SKID
echo OCSP=$OCSP
}
echo -e "y\n\ny\ny\n${CA_SKID}\n\n\n\n${CA_SKID}\n\n2\n7\n${OCSP}\n\n\n\n" | \
  certutil -S -d /etc/pki/astra-ca/nssdb -f /etc/pki/astra-ca/nssdb/pwdfile.txt \
    -z /etc/pki/astra-ca/nssdb/noisefile.txt \
    -x \
    -s "$pki_ca_signing_subject_dn" \
    -n "$pki_ca_signing_nickname" \
    -k "$pki_ca_signing_key_type" \
    -g "$pki_ca_signing_key_size" \
    -m "$pki_ca_signing_serial_number" \
    -h "$pki_ca_signing_token" \
    -Z ${pki_ca_signing_key_algorithm/with*/}  \
    -v 240 \
    -2 -3 \
    --keyUsage digitalSignature,nonRepudiation,certSigning,crlSigning,critical \
    --extAIA \
    --extSKID \
    -t TC,C,C

certutil -L -d /etc/pki/astra-ca/nssdb -n "$pki_ca_signing_nickname" -a > /etc/pki/astra-ca/ca_signing.crt

CERT=$(certutil -L -d /etc/pki/astra-ca/nssdb/ -n "$pki_ca_signing_nickname" -a  | tee /dev/shm/cert.crt | grep -v CERTIFICATE | tr -d '\r\n')
PUB_KEY=$(openssl x509 -in /dev/shm/cert.crt -pubkey -noout | grep -v KEY | tr -d '\r\n')
NOTAFTER=`date --utc --date="$(openssl x509 -in /dev/shm/cert.crt -enddate -noout | cut -d'=' -f2)" +%Y%m%d%H%M%SZ`
ldapadd -v -D "$pki_ds_bind_dn" -w $pki_ds_password -H ldap://$pki_ds_hostname:$pki_ds_ldap_port << EOF
dn: cn=1,ou=certificateRepository,ou=ca,$pki_ds_base_dn
objectClass: top
objectClass: certificateRecord
algorithmId: 1.2.840.113549.1.1.1
autoRenew: ENABLED
certStatus: VALID
dateOfCreate: $(date --utc +%Y%m%d%H%M%SZ)
dateOfModify: $(date --utc +%Y%m%d%H%M%SZ)
duration: $((240*2592000))
extension: 2.5.29.35
extension: 2.5.29.14
extension: 1.3.6.1.5.5.7.1.1
extension: 2.5.29.19;isCA=true,pathLen=-1
extension: 2.5.29.15
issuedBy: system
issuerName: CN=Certificate Authority,O=TESTDOMAIN.TEST
metaInfo: profileId:caCACert
notAfter: $NOTAFTER
notBefore: $(date --utc +%Y%m%d%H%M%SZ)
publicKeyData:: $PUB_KEY
serialno: 011
signingAlgorithmId: 1.2.840.113549.1.1.11
subjectName: $pki_ca_signing_subject_dn
userCertificate;binary:: $CERT
version: 2
EOF
echo "ldapadd 1 $pki_ds_base_dn: ->" $?

${DEBUG} && {
echo "-----------------------------------"
echo "Выпуск OCSP Signing Certificate"
echo "-----------------------------------"
echo -CA_SKID ${CA_SKID}
echo    -s "$pki_ocsp_signing_subject_dn"
echo    -c "$pki_ca_signing_nickname"
echo     n "$pki_ocsp_signing_nickname"
echo    -h "$pki_ocsp_signing_token"
echo    -k "$pki_ocsp_signing_key_type"
echo    -g "$pki_ocsp_signing_key_size"
echo    -Z ${pki_ocsp_signing_key_algorithm/with*/}
}

echo -e "y\n${CA_SKID}\n\n\n\n2\n7\n${OCSP}\n\n\n\n" | \
  certutil -S -d /etc/pki/astra-ca/nssdb -f /etc/pki/astra-ca/nssdb/pwdfile.txt \
    -z /etc/pki/astra-ca/nssdb/noisefile.txt \
    -s "$pki_ocsp_signing_subject_dn" \
    -c "$pki_ca_signing_nickname" \
    -n "$pki_ocsp_signing_nickname" \
    -h "$pki_ocsp_signing_token" \
    -k "$pki_ocsp_signing_key_type" \
    -g "$pki_ocsp_signing_key_size" \
    -Z ${pki_ocsp_signing_key_algorithm/with*/} \
    -v 24 \
    -m 2 \
    -3 \
    --extAIA \
    --extKeyUsage ocspResponder \
    --extGeneric 1.3.6.1.5.5.7.48.1.5:not-critical:/dev/null \
    -t u,u,u

certutil -L -d /etc/pki/astra-ca/nssdb -n "$pki_ocsp_signing_nickname" -a > /etc/pki/astra-ca/oscp_signing.crt

CERT=$(grep -v CERTIFICATE /etc/pki/astra-ca/oscp_signing.crt | tr -d '\r\n')
PUB_KEY=$(openssl x509 -in /etc/pki/astra-ca/oscp_signing.crt -pubkey -noout | grep -v KEY | tr -d '\r\n')
NOTAFTER=`date --utc --date="$(openssl x509 -in /etc/pki/astra-ca/oscp_signing.crt -enddate -noout | cut -d'=' -f2)" +%Y%m%d%H%M%SZ`
ldapadd -v -D "$pki_ds_bind_dn" -w $pki_ds_password -H ldap://$pki_ds_hostname:$pki_ds_ldap_port << EOF
dn: cn=2,ou=certificateRepository,ou=ca,$pki_ds_base_dn
objectClass: top
objectClass: certificateRecord
algorithmId: 1.2.840.113549.1.1.1
autoRenew: ENABLED
certStatus: VALID
dateOfCreate: $(date --utc +%Y%m%d%H%M%SZ)
dateOfModify: $(date --utc +%Y%m%d%H%M%SZ)
duration: $((24*2592000))
extension: 2.5.29.35
extension: 1.3.6.1.5.5.7.1.1
extension: 2.5.29.37
extension: 1.3.6.1.5.5.7.48.1.5
issuedBy: system
issuerName: $pki_ca_signing_subject_dn
metaInfo: profileId:caOCSPCert
notAfter: $NOTAFTER
notBefore: $(date --utc +%Y%m%d%H%M%SZ)
publicKeyData:: $PUB_KEY
serialno: 012
signingAlgorithmId: 1.2.840.113549.1.1.11
subjectName: $pki_ocsp_signing_subject_dn
userCertificate;binary:: $CERT
version: 2
EOF
echo "ldapadd 2 $pki_ocsp_signing_subject_dn ->" $?

${DEBUG} && {
echo "---------------------------------"
echo "Выпуск SSL Server certificate"
echo "---------------------------------"
echo CA_CKID=$CA_SKID
echo OCSP=$OCSP
echo -s "$pki_sslserver_subject_dn"
echo -c "$pki_ca_signing_nickname"
echo _n "$pki_sslserver_nickname"
echo -h "$pki_sslserver_token"
echo -k "$pki_sslserver_key_type"
echo -g "$pki_sslserver_key_size"
echo -Z ${pki_sslserver_key_algorithm/with*/}
echo -8 $pki_hostname
}
echo -e "y\n${CA_SKID}\n\n\n\n2\n7\n${OCSP}\n\n\n\n" | \
  certutil -S -d /etc/pki/astra-ca/nssdb -f /etc/pki/astra-ca/nssdb/pwdfile.txt \
    -z /etc/pki/astra-ca/nssdb/noisefile.txt \
    -s "$pki_sslserver_subject_dn" \
    -c "$pki_ca_signing_nickname" \
    -n "$pki_sslserver_nickname" \
    -h "$pki_sslserver_token" \
    -k "$pki_sslserver_key_type" \
    -g "$pki_sslserver_key_size" \
    -Z ${pki_sslserver_key_algorithm/with*/} \
    -v 24 \
    -m 3 \
    --keyUsage critical,dataEncipherment,digitalSignature,keyEncipherment \
    --extKeyUsage serverAuth \
    --nsCertType sslServer \
    -8 "$pki_security_domain_hostname" \
    -3 \
    --extAIA \
    -t u,u,u

certutil -L -d /etc/pki/astra-ca/nssdb -n "$pki_sslserver_nickname" -a > /etc/pki/astra-ca/sslserver.crt
echo "certutil -S ->" $?

CERT=$(grep -v CERTIFICATE /etc/pki/astra-ca/sslserver.crt | tr -d '\r\n')
PUB_KEY=$(openssl x509 -in /etc/pki/astra-ca/sslserver.crt -pubkey -noout | grep -v KEY | tr -d '\r\n')
NOTAFTER=`date --utc --date="$(openssl x509 -in /etc/pki/astra-ca/sslserver.crt -enddate -noout | cut -d'=' -f2)" +%Y%m%d%H%M%SZ`
ldapadd -v -D "$pki_ds_bind_dn" -w $pki_ds_password -H ldap://$pki_ds_hostname:$pki_ds_ldap_port << EOF
dn: cn=3,ou=certificateRepository,ou=ca,$pki_ds_base_dn
objectClass: top
objectClass: certificateRecord
algorithmId: 1.2.840.113549.1.1.1
autoRenew: ENABLED
certStatus: VALID
dateOfCreate: $(date --utc +%Y%m%d%H%M%SZ)
dateOfModify: $(date --utc +%Y%m%d%H%M%SZ)
duration: $((24*2592000))
extension: 2.5.29.35
extension: 1.3.6.1.5.5.7.1.1
extension: 2.5.29.37
extension: 2.5.29.17
extension: 2.5.29.15
issuedBy: system
issuerName: $pki_ca_signing_subject_dn
metaInfo: profileId:caServerCert
notAfter: $NOTAFTER
notBefore: $(date --utc +%Y%m%d%H%M%SZ)
publicKeyData:: $PUB_KEY
serialno: 013
signingAlgorithmId: 1.2.840.113549.1.1.11
subjectName: $pki_sslserver_subject_dn
userCertificate;binary:: $CERT
version: 2
EOF
echo "ldapadd 3 $pki_sslserver_subject_dn ->" $?

${DEBUG} && {
echo "-----------------------------------"
echo "Выпуск subsystem CA certificate"
echo "-----------------------------------"
echo CA_CKID=$CA_SKID
echo OCSP=$OCSP
echo -s "$pki_subsystem_subject_dn"
echo -c "$pki_ca_signing_nickname"
echo _n "$pki_subsystem_nickname"
echo -h "$pki_subsystem_token"
echo -k "$pki_subsystem_key_type"
echo -g "$pki_subsystem_key_size"
echo -Z ${pki_subsystem_key_algorithm/with*/}
}

echo -e "y\n${CA_SKID}\n\n\n\n2\n7\n${OCSP}\n\n\n\n" | \
  certutil -S -d /etc/pki/astra-ca/nssdb -f /etc/pki/astra-ca/nssdb/pwdfile.txt \
    -z /etc/pki/astra-ca/nssdb/noisefile.txt \
    -s "$pki_subsystem_subject_dn" \
    -c "$pki_ca_signing_nickname" \
    -n "$pki_subsystem_nickname" \
    -h "$pki_subsystem_token" \
    -k "$pki_subsystem_key_type" \
    -g "$pki_subsystem_key_size" \
    -Z ${pki_subsystem_key_algorithm/with*/} \
    -v 24 \
    -m 4 \
    --keyUsage critical,dataEncipherment,keyEncipherment,digitalSignature,nonRepudiation \
    --extKeyUsage clientAuth,serverAuth \
    -3 \
    --extAIA \
    -t u,u,u

certutil -L -d /etc/pki/astra-ca/nssdb -n "$pki_subsystem_nickname" -a > /etc/pki/astra-ca/subsystem.crt
echo "certutil -L ->" $?
CERT=$(grep -v CERTIFICATE /etc/pki/astra-ca/subsystem.crt | tr -d '\r\n')
PUB_KEY=$(openssl x509 -in /etc/pki/astra-ca/subsystem.crt -pubkey -noout | grep -v KEY | tr -d '\r\n')
NOTAFTER=`date --utc --date="$(openssl x509 -in /etc/pki/astra-ca/subsystem.crt -enddate -noout | cut -d'=' -f2)" +%Y%m%d%H%M%SZ`
ldapadd -v -D "$pki_ds_bind_dn" -w $pki_ds_password -H ldap://$pki_ds_hostname:$pki_ds_ldap_port << EOF
dn: cn=4,ou=certificateRepository,ou=ca,$pki_ds_base_dn
objectClass: top
objectClass: certificateRecord
algorithmId: 1.2.840.113549.1.1.1
autoRenew: ENABLED
certStatus: VALID
dateOfCreate: $(date --utc +%Y%m%d%H%M%SZ)
dateOfModify: $(date --utc +%Y%m%d%H%M%SZ)
duration: $((24*2592000))
extension: 2.5.29.35
extension: 1.3.6.1.5.5.7.1.1
extension: 2.5.29.37
extension: 2.5.29.15
issuedBy: system
issuerName: $pki_ca_signing_subject_dn
metaInfo: profileId:caSubsystemCert
notAfter: $NOTAFTER
notBefore: $(date --utc +%Y%m%d%H%M%SZ)
publicKeyData:: $PUB_KEY
serialno: 014
signingAlgorithmId: 1.2.840.113549.1.1.11
subjectName: $pki_subsystem_subject_dn
userCertificate;binary:: $CERT
version: 2
EOF
echo "ldapadd 4 $pki_subsystem_subject_dn ->" $?

mkdir -p /var/lib/pki/pki-tomcat/alias/
pk12util -d /etc/pki/astra-ca/nssdb -o /var/lib/pki/pki-tomcat/alias/ca_backup_keys.p12 -n "$pki_subsystem_nickname" \
    -k /etc/pki/astra-ca/nssdb/pwdfile.txt -W $pki_client_pkcs12_password
${DEBUG} && {
echo "-- List the keys and certificates in ca_backup_keys.p12 file"
pk12util -l /var/lib/pki/pki-tomcat/alias/ca_backup_keys.p12 -W $pki_client_pkcs12_password
echo "pk12util -> " $?
}

${DEBUG} && {
echo "---------------------------------------"
echo "Выпуск audit signing CA certificate"
echo "---------------------------------------"
echo CA_CKID=$CA_SKID
echo OCSP=$OCSP
echo -s "$pki_audit_signing_subject_dn" # cn=CA Audit,O=TESTDOMAIN.TEST
echo -c "$pki_ca_signing_nickname"
echo _n "$pki_audit_signing_nickname" # auditSigningCert cert-pki-ca
echo -h "$pki_audit_signing_token"
echo -k "$pki_audit_signing_key_type"
echo -g "$pki_audit_signing_key_size"
echo -Z ${pki_audit_signing_key_algorithm/with*/}
}
echo -e "y\n${CA_SKID}\n\n\n\n2\n7\n${OCSP}\n\n\n\n" | \
  certutil -S -d /etc/pki/astra-ca/nssdb -f /etc/pki/astra-ca/nssdb/pwdfile.txt \
    -z /etc/pki/astra-ca/nssdb/noisefile.txt \
    -s "$pki_audit_signing_subject_dn" \
    -c "$pki_ca_signing_nickname" \
    -n "$pki_audit_signing_nickname" \
    -h "$pki_audit_signing_token" \
    -k "$pki_audit_signing_key_type" \
    -g "$pki_audit_signing_key_size" \
    -Z ${pki_audit_signing_key_algorithm/with*/} \
    -v 24 \
    -m 5 \
    --keyUsage critical,digitalSignature,nonRepudiation \
    --extKeyUsage clientAuth,serverAuth \
    -3 \
    --extAIA \
    -t u,u,u

certutil -L -d /etc/pki/astra-ca/nssdb -n "$pki_audit_signing_nickname" -a > /etc/pki/astra-ca/audit_signing.crt
echo "certutil -L ->" $?

CERT=$(grep -v CERTIFICATE /etc/pki/astra-ca/audit_signing.crt | tr -d '\r\n')
PUB_KEY=$(openssl x509 -in /etc/pki/astra-ca/audit_signing.crt -pubkey -noout | grep -v KEY | tr -d '\r\n')
NOTAFTER=`date --utc --date="$(openssl x509 -in /etc/pki/astra-ca/audit_signing.crt -enddate -noout | cut -d'=' -f2)" +%Y%m%d%H%M%SZ`
ldapadd -v -D "$pki_ds_bind_dn" -w $pki_ds_password -H ldap://$pki_ds_hostname:$pki_ds_ldap_port << EOF
dn: cn=5,ou=certificateRepository,ou=ca,$pki_ds_base_dn
objectClass: top
objectClass: certificateRecord
algorithmId: 1.2.840.113549.1.1.1
autoRenew: ENABLED
certStatus: VALID
dateOfCreate: $(date --utc +%Y%m%d%H%M%SZ)
dateOfModify: $(date --utc +%Y%m%d%H%M%SZ)
duration: $((24*2592000))
extension: 2.5.29.35
extension: 1.3.6.1.5.5.7.1.1
extension: 2.5.29.15
issuedBy: system
issuerName: $pki_ca_signing_subject_dn
metaInfo: profileId:caSubsystemCert
notAfter: $NOTAFTER
notBefore: $(date --utc +%Y%m%d%H%M%SZ)
publicKeyData:: $PUB_KEY
serialno: 015
signingAlgorithmId: 1.2.840.113549.1.1.11
subjectName: $pki_audit_signing_subject_dn
userCertificate;binary:: $CERT
version: 2
EOF
echo "ldapadd 5 $pki_audit_signing_subject_dn ->" $?

${DEBUG} && {
  echo "--------------------------------------"
  echo "Выпуск CA httpd Server certificate"
  echo "--------------------------------------"
  echo CA_CKID=$CA_SKID # 0xcd0404bce8bd875b1e533e0458e3abd6955ab176
  echo OCSP=$OCSP # http://ipa-ca.testdomain.test/ca/ocsp
  echo -c "$pki_ca_signing_nickname" # caSigningCert cert-pki-ca
  echo ${pki_dns_domainname^^} # TESTDOMAIN.TEST
  echo ${pki_hostname} # ipasrv.testdomain.test
  tmp=${OCSP#*//}
  ocsp_hostname=${tmp%%/*} # ipa-ca.testdomain.test
  echo -8 $pki_security_domain_hostname,$ocsp_hostname # ipasrv.testdomain.test,ipa-ca.testdomain.test
}

openssl genrsa -out /etc/pki/astra-ca/cahttpd.key 2048
openssl req -key /etc/pki/astra-ca/cahttpd.key -new -sha256 -subj "/O=${pki_dns_domainname^^}/CN=${pki_hostname}" \
    -out /etc/pki/astra-ca/cahttpd.csr -outform DER \
    -addext "subjectKeyIdentifier = hash"
    #-addext "subjectAltName = otherName:1.3.6.1.5.2.2;UTF8:HTTP/ipasrv.testdomain.test@TESTDOMAIN.TEST"

SERIAL=$((1+$(ldapsearch -L -D "$pki_ds_bind_dn" -w $pki_ds_password -H ldap://$pki_ds_hostname:$pki_ds_ldap_port -b ou=certificateRepository,ou=ca,o=ipaca -s one | grep cn: | tail -1 | cut -d ':' -f2)))


echo -e "y\n${CA_SKID}\n\n\n\n2\n7\n${OCSP}\n\n\n\n" | \
  certutil -C -d /etc/pki/astra-ca/nssdb  \
    -f /etc/pki/astra-ca/nssdb/pwdfile.txt \
    -i /etc/pki/astra-ca/cahttpd.csr \
    -o /etc/pki/astra-ca/cahttpd.der \
    -c "$pki_ca_signing_nickname" \
    -Z SHA256 \
    -v 24 \
    -m $SERIAL \
    --keyUsage critical,dataEncipherment,digitalSignature,keyEncipherment,nonRepudiation \
    --extKeyUsage serverAuth,clientAuth \
    -8 "$pki_security_domain_hostname",$ocsp_hostname \
    -3 \
    --extAIA
echo "certutil -C ->" $?

openssl x509 -in /etc/pki/astra-ca/cahttpd.der -out /etc/pki/astra-ca/cahttpd.crt -outform PEM
echo "openssl DER->PEM cahttpd.crt ->" $?

CERT=$(grep -v CERTIFICATE /etc/pki/astra-ca/cahttpd.crt | tr -d '\r\n')
PUB_KEY=$(openssl x509 -in /etc/pki/astra-ca/cahttpd.crt -pubkey -noout | grep -v KEY | tr -d '\r\n')
NOTAFTER=`date --utc --date="$(openssl x509 -in /etc/pki/astra-ca/cahttpd.crt -enddate -noout | cut -d'=' -f2)" +%Y%m%d%H%M%SZ`
SUBJECT=$(openssl x509 -in /etc/pki/astra-ca/cahttpd.crt -subject -noout | tr -d ' ' | cut -d '=' -f2-)
ldapadd -v -D "$pki_ds_bind_dn" -w $pki_ds_password -H ldap://$pki_ds_hostname:$pki_ds_ldap_port << EOF
dn: cn=${SERIAL},ou=certificateRepository,ou=ca,$pki_ds_base_dn
objectClass: top
objectClass: certificateRecord
algorithmId: 1.2.840.113549.1.1.1
autoRenew: ENABLED
certStatus: VALID
dateOfCreate: $(date --utc +%Y%m%d%H%M%SZ)
dateOfModify: $(date --utc +%Y%m%d%H%M%SZ)
duration: $((24*2592000))
extension: 2.5.29.35
extension: 1.3.6.1.5.5.7.1.1
extension: 2.5.29.37
extension: 2.5.29.31
extension: 2.5.29.14
extension: 2.5.29.17
extension: 2.5.29.15
issuedBy: ipara
issuerName: $pki_ca_signing_subject_dn
metaInfo: profileId:caIPAserviceCert
notAfter: $NOTAFTER
notBefore: $(date --utc +%Y%m%d%H%M%SZ)
publicKeyData:: $PUB_KEY
serialno: 0${#SERIAL}$SERIAL
signingAlgorithmId: 1.2.840.113549.1.1.11
subjectName: $pki_sslserver_subject_dn
userCertificate;binary:: $CERT
version: 2
EOF
echo "ldapadd $SERIAL $pki_sslserver_subject_dn ->" $?

${DEBUG} && {
echo "-----------------"
echo "Настройка Apache2"
echo "-----------------"
}

#cp cahttpd.crt /etc/pki/astra-ca/cahttpd.crt
chown www-data:www-data /etc/pki/astra-ca/cahttpd.crt
echo "chown cahttpd.crt ->" $?
chown www-data:www-data /etc/pki/astra-ca/cahttpd.key
echo "chown cahttpd.key ->" $?
chmod +r /etc/pki/astra-ca/ca_signing.crt
cp /etc/pki/astra-ca/ca_signing.crt /etc/ipa/ca.crt
echo "cp ca_signing.crt ->" $?

systemctl stop apache2
a2enconf astra-ca.conf
echo "a2enconf astra-ca.conf ->" $?
a2ensite astra-ca.conf
echo "a2ensite astra-ca.conf ->" $?

echo -e "#astra-ca pkispawn\n<IfModule ssl_module>\n\tListen 8443\n</IfModule>\n" >> /etc/apache2/ports.conf
echo -e "#astra-ca pkispawn\nListen 8080\n" >> /etc/apache2/ports.conf
echo -e "#astra-ca postinst\n<IfModule ssl_module>\n\tListen 8009\n</IfModule>\n" >> /etc/apache2/ports.conf

a2dismod proxy_ajp
echo "a2dismod proxy_ajp ->" $?

systemctl start apache2
echo "start apache2 ->" $?

systemctl enable apache2
echo "enable apache2 ->" $?

${DEBUG} && {
  echo "------------------------------------------"
  echo "Импорт dogtag шаблонов сертификатов в LDAP"
  echo "------------------------------------------"
  echo pki_profiles_in_ldap = $pki_profiles_in_ldap
  echo pki_ds_bind_dn       = $pki_ds_bind_dn
  echo pki_ds_ldap_port     = $pki_ds_ldap_port
  echo pki_ds_ldaps_port    = $pki_ds_ldaps_port
  echo pki_ds_password      = $pki_ds_password
  }
load_profiles $pki_ds_ldap_port $pki_ds_password
echo "ldap_profile -> " $?

${DEBUG} && {
echo "----------------------------"
echo "Выпуск admin certificate"
echo "----------------------------"
echo pki_admin_subject_dn:       $pki_admin_subject_dn # cn=ipa-ca-agent,O=TESTDOMAIN.TEST
echo pki_ca_signing_nickname:    $pki_ca_signing_nickname
echo pki_admin_cert_file:        $pki_admin_cert_file
echo pki_admin_nickname:         $pki_admin_nickname
echo pki_client_admin_cert_p12:  $pki_client_admin_cert_p12
echo pki_client_pkcs12_password: $pki_client_pkcs12_password
}

# Creating /root/.dogtag/pki-tomcat/ca/alias
mkdir -v -p /root/.dogtag/pki-tomcat/ca/alias
chmod -v 755 /root/.dogtag/pki-tomcat/ca/alias

#  Creating password file
cat /dev/urandom | tr -dc A-Za-z0-9 | head -c20 > /root/.dogtag/pki-tomcat/ca/password.conf
chmod -v 660 /root/.dogtag/pki-tomcat/ca/password.conf

# Creating NSSDB
certutil -N -d /root/.dogtag/pki-tomcat/ca/alias -f /root/.dogtag/pki-tomcat/ca/password.conf
echo "certutil -N ->" $?

#Выпуск CSR for cn=ipa-ca-agent,O=TESTDOMAIN.TEST
cat /dev/urandom | tr -dc A-Za-z0-9 | head -c20 > /root/.dogtag/pki-tomcat/ca/alias/noise
certutil -R -d /root/.dogtag/pki-tomcat/ca/alias \
            -s $pki_admin_subject_dn \
            -k rsa -g 2048 \
            -z /root/.dogtag/pki-tomcat/ca/alias/noise \
            -f /root/.dogtag/pki-tomcat/ca/password.conf \
            -o /root/.dogtag/pki-tomcat/ca/alias/admin_pkcs10.csr \
            -a
echo "certutil -R ->" $?
rm -f /root/.dogtag/pki-tomcat/ca/alias/noise

#Singn admin cert
SERIAL=$((1+$(ldapsearch -L -D "$pki_ds_bind_dn" -w $pki_ds_password -H ldap://$pki_ds_hostname:$pki_ds_ldap_port -b ou=certificateRepository,ou=ca,$pki_ds_base_dn -s one | grep cn: | tail -1 | cut -d ':' -f2)))
echo -e "y\n${CA_SKID}\n\n\n\n2\n7\n${OCSP}\n\n\n\n" | \
    certutil -C -d /etc/pki/astra-ca/nssdb -f /etc/pki/astra-ca/nssdb/pwdfile.txt \
         -c "$pki_ca_signing_nickname" \
         -i /root/.dogtag/pki-tomcat/ca/alias/admin_pkcs10.csr \
         -o $pki_admin_cert_file \
         -m $SERIAL \
         -v 24 \
         --keyUsage critical,digitalSignature,nonRepudiation,keyEncipherment \
         --extKeyUsage clientAuth,emailProtection \
         -3 \
         --extAIA \
         -a
echo "certutil -C ->" $?

CERT=$(grep -v CERTIFICATE $pki_admin_cert_file | tr -d '\r\n')

PUB_KEY=$(openssl x509 -in $pki_admin_cert_file -pubkey -noout | grep -v KEY | tr -d '\r\n')
NOTAFTER=`date --utc --date="$(openssl x509 -in $pki_admin_cert_file -enddate -noout | cut -d'=' -f2)" +%Y%m%d%H%M%SZ`
ldapadd -v -D "$pki_ds_bind_dn" -w $pki_ds_password -H ldap://$pki_ds_hostname:$pki_ds_ldap_port << EOF
dn: cn=$SERIAL,ou=certificateRepository,ou=ca,$pki_ds_base_dn
objectClass: top
objectClass: certificateRecord
algorithmId: 1.2.840.113549.1.1.1
autoRenew: ENABLED
certStatus: VALID
dateOfCreate: $(date --utc +%Y%m%d%H%M%SZ)
dateOfModify: $(date --utc +%Y%m%d%H%M%SZ)
duration: $((24*2592000))
extension: 2.5.29.35
extension: 1.3.6.1.5.5.7.1.1
extension: 2.5.29.37
extension: 2.5.29.15
issuedBy: system
issuerName: $pki_ca_signing_subject_dn
metaInfo: profileId:caAdminCert
notAfter: $NOTAFTER
notBefore: $(date --utc +%Y%m%d%H%M%SZ)
publicKeyData:: $PUB_KEY
serialno: 0${#SERIAL}$SERIAL
signingAlgorithmId: 1.2.840.113549.1.1.11
subjectName: $pki_admin_subject_dn
userCertificate;binary:: $CERT
version: 2
EOF
echo "ldapadd $SERIAL $pki_admin_subject_dn ->" $?

#Importing admin cert into /root/.dogtag/pki-tomcat/ca/alias
certutil -A -d /root/.dogtag/pki-tomcat/ca/alias \
            -f /root/.dogtag/pki-tomcat/ca/password.conf \
            -n "$pki_admin_nickname" \
            -a \
            -i $pki_admin_cert_file \
            -t ,,
echo "certutil -A ->" $?

# Exporting ipa-ca-agent cert and key into /root/ca-agent.p12
pk12util -d /root/.dogtag/pki-tomcat/ca/alias \
         -o $pki_client_admin_cert_p12 \
         -n $pki_admin_nickname \
         -W $pki_client_pkcs12_password \
         -k /root/.dogtag/pki-tomcat/ca/password.conf \
         -c AES-128-CBC \
         -C NONE
echo "pk12util -o ->" $?

#systemctl restart dirsrv@${realm/./-}
#echo "systemctl restart dirsrv@${realm/./-} -> $?"

#stat /root/.dogtag/pki-tomcat/ca_admin.cert
#stat /root/ca-agent.p12


CA_ADMIN_CERT=$(grep -v CERTIFICATE ${pki_admin_cert_file} | tr -d '\r\n')

${DEBUG} && {
echo "---------------------------------------------------"
echo "Сохранить pki_admin_cert в запись пользователя LDAP"
echo "---------------------------------------------------"
echo CA_ADMIN_CERT: ${CA_ADMIN_CERT}
echo pki_ds_bind_dn: ${pki_ds_bind_dn} # o=kra,o=ipaca
echo pki_ds_password: ${pki_ds_password}
echo pki_admin_uid: ${pki_admin_uid}
echo pki_ds_base_dn: ${pki_ds_base_dn}
echo pki_admin_name: ${pki_admin_name}
echo pki_admin_email: ${pki_admin_email}
echo pki_admin_password: ${pki_admin_password}
echo pki_ca_signing_subject_dn: ${pki_ca_signing_subject_dn}
echo pki_ca_signing_subject_dn: ${pki_ca_signing_subject_dn}
}

ldapmodify -D "${pki_ds_bind_dn}" -w ${pki_ds_password} -H ldap://localhost:389 -a << EOF
dn: uid=${pki_admin_uid},ou=People,${pki_ds_base_dn}
objectClass: top
objectClass: person
objectClass: organizationalPerson
objectClass: inetOrgPerson
objectClass: cmsuser
uid: ${pki_admin_uid}
sn: ${pki_admin_name}
cn: ${pki_admin_name}
mail: ${pki_admin_email}
usertype: adminType
userstate: 1
userPassword: ${pki_admin_password}
description: 2;6;${pki_ca_signing_subject_dn};${pki_ca_signing_subject_dn}
userCertificate:: ${CA_ADMIN_CERT}
EOF
echo "ldapmodify ${pki_admin_uid} ->" $?

cp /var/log/pkispawn.log /var/log/pkispawn_${SUBSYSTEM}.log

#-------------KRA-------------
elif [[ "${SUBSYSTEM}" == "KRA" ]]; then

CA_SKID="0x$(echo "CN=Certificate Authority,O=TESTDOMAIN.TEST" | sha1sum | cut -d' ' -f1)"
OCSP="http://ipa-ca.testdomain.test/ca/ocsp"
CA_NICKNAME="caSigningCert cert-pki-ca"

${DEBUG} && {
echo "==========================================================================="
echo "           KRA (Key Recovery Authority) — подсистема FreeIPA,"
echo "обеспечивающая архивирование и восстановление закрытых ключей пользователей"
echo "==========================================================================="
echo CA_CKID: $CA_SKID
echo OCSP: $OCSP
echo CA_NICKNAME: $CA_NICKNAME
}
${DEBUG} && {
echo "------------------------------------"
echo "Выпуск KRA Transport Certificate"
echo "------------------------------------"
echo -s "$pki_transport_subject_dn" # cn=KRA Transport Certificate,O=TESTDOMAIN.TEST
echo -c "$CA_NICKNAME" # caSigningCert cert-pki-ca
echo _n "$pki_transport_nickname" # transportCert cert-pki-kra
echo -h "$pki_transport_token" # internal
echo -k "$pki_transport_key_type" # rsa
echo -g "$pki_transport_key_size" # 2048
echo -Z ${pki_transport_key_algorithm/with*/} #SHA256withRSA
}

SERIAL=$((1+$(ldapsearch -L -D "$pki_ds_bind_dn" -w $pki_ds_password -H ldap://$pki_ds_hostname:$pki_ds_ldap_port -b ou=certificateRepository,ou=ca,o=ipaca -s one | grep cn: | tail -1 | cut -d ':' -f2)))

echo -e "y\n${CA_SKID}\n\n\n\n2\n7\n${OCSP}\n\n\n\n" | \
  certutil -S -d /etc/pki/astra-ca/nssdb -f /etc/pki/astra-ca/nssdb/pwdfile.txt \
    -z /etc/pki/astra-ca/nssdb/noisefile.txt \
    -s "$pki_transport_subject_dn" \
    -c "$CA_NICKNAME" \
    -n "$pki_transport_nickname" \
    -h "$pki_transport_token" \
    -k "$pki_transport_key_type" \
    -g "$pki_transport_key_size" \
    -Z ${pki_transport_key_algorithm/with*/} \
    -v 24 \
    -m $SERIAL \
    --keyUsage critical,digitalSignature,nonRepudiation,keyEncipherment,dataEncipherment \
    --extKeyUsage clientAuth \
    -3 \
    --extAIA \
    -t u,u,u

echo "certutil -S transportCert ->" $?
certutil -L -d /etc/pki/astra-ca/nssdb -n "$pki_transport_nickname" -a > /etc/pki/astra-ca/transport_signing.crt
CERT=$(grep -v CERTIFICATE /etc/pki/astra-ca/transport_signing.crt | tr -d '\r\n')

PUB_KEY=$(openssl x509 -in /etc/pki/astra-ca/transport_signing.crt -pubkey -noout | grep -v KEY | tr -d '\r\n')
NOTAFTER=`date --utc --date="$(openssl x509 -in /etc/pki/astra-ca/transport_signing.crt -enddate -noout | cut -d'=' -f2)" +%Y%m%d%H%M%SZ`
ldapadd -v -D "$pki_ds_bind_dn" -w $pki_ds_password -H ldap://$pki_ds_hostname:$pki_ds_ldap_port << EOF
dn: cn=$SERIAL,ou=certificateRepository,ou=ca,o=ipaca
objectClass: top
objectClass: certificateRecord
algorithmId: 1.2.840.113549.1.1.1
autoRenew: ENABLED
certStatus: VALID
dateOfCreate: $(date --utc +%Y%m%d%H%M%SZ)
dateOfModify: $(date --utc +%Y%m%d%H%M%SZ)
duration: $((24*2592000))
extension: 2.5.29.35
extension: 1.3.6.1.5.5.7.1.1
extension: 2.5.29.37
extension: 2.5.29.15
issuedBy: admin
issuerName: CN=Certificate Authority,O=TESTDOMAIN.TEST
metaInfo: profileId:caIPAserviceCert
notAfter: $NOTAFTER
notBefore: $(date --utc +%Y%m%d%H%M%SZ)
publicKeyData:: $PUB_KEY
serialno: 0${#SERIAL}$SERIAL
signingAlgorithmId: 1.2.840.113549.1.1.11
subjectName: $pki_transport_subject_dn
userCertificate;binary:: $CERT
version: 2
EOF
echo "ldapadd $SERIAL $pki_transport_nickname ->" $?


${DEBUG} && {
echo "----------------------------------"
echo "Выпуск KRA Storage Certificate"
echo "----------------------------------"
echo pki_storage_key_algorithm = $pki_storage_key_algorithm # SHA256withRSA
echo pki_storage_key_size = $pki_storage_key_size # 2048
echo pki_storage_key_type = $pki_storage_key_type # rsa
echo pki_storage_nickname = $pki_storage_nickname # storageCert cert-pki-kra
echo pki_storage_signing_algorithm = $pki_storage_signing_algorithm # SHA256withRSA
echo pki_storage_subject_dn = $pki_storage_subject_dn # cn=KRA Storage Certificate,O=TESTDOMAIN.TEST
echo pki_storage_token = $pki_storage_token # internal
echo pki_ds_bind_dn $pki_ds_bind_dn
echo pki_ds_password $pki_ds_password
echo pki_ds_hostname $pki_ds_hostname
echo pki_ds_ldap_port $pki_ds_ldap_port
echo pki_ds_base_dn $pki_ds_base_dn
}

SERIAL=$((1+$(ldapsearch -L -D "$pki_ds_bind_dn" -w $pki_ds_password -H ldap://$pki_ds_hostname:$pki_ds_ldap_port -b ou=certificateRepository,ou=ca,o=ipaca -s one | grep cn: | tail -1 | cut -d ':' -f2)))

echo -e "y\n${CA_SKID}\n\n\n\n2\n7\n${OCSP}\n\n\n\n" | \
  certutil -S -d /etc/pki/astra-ca/nssdb -f /etc/pki/astra-ca/nssdb/pwdfile.txt \
    -z /etc/pki/astra-ca/nssdb/noisefile.txt \
    -s "$pki_storage_subject_dn" \
    -c "$CA_NICKNAME" \
    -n "$pki_storage_nickname" \
    -h "$pki_storage_token" \
    -k "$pki_storage_key_type" \
    -g "$pki_storage_key_size" \
    -Z ${pki_storage_key_algorithm/with*/} \
    -v 24 \
    -m $SERIAL \
    --keyUsage critical,digitalSignature,nonRepudiation,keyEncipherment,dataEncipherment \
    --extKeyUsage clientAuth \
    -3 \
    --extAIA \
    -t u,u,u

echo "certutil -S storageCert ->" $?
certutil -L -d /etc/pki/astra-ca/nssdb -n "$pki_storage_nickname" -a > /etc/pki/astra-ca/storage_signing.crt
CERT=$(grep -v CERTIFICATE /etc/pki/astra-ca/storage_signing.crt | tr -d '\r\n')

PUB_KEY=$(openssl x509 -in /etc/pki/astra-ca/storage_signing.crt -pubkey -noout | grep -v KEY | tr -d '\r\n')
NOTAFTER=`date --utc --date="$(openssl x509 -in /etc/pki/astra-ca/storage_signing.crt -enddate -noout | cut -d'=' -f2)" +%Y%m%d%H%M%SZ`
ldapadd -v -D "$pki_ds_bind_dn" -w $pki_ds_password -H ldap://$pki_ds_hostname:$pki_ds_ldap_port << EOF
dn: cn=$SERIAL,ou=certificateRepository,ou=ca,o=ipaca
objectClass: top
objectClass: certificateRecord
algorithmId: 1.2.840.113549.1.1.1
autoRenew: ENABLED
certStatus: VALID
dateOfCreate: $(date --utc +%Y%m%d%H%M%SZ)
dateOfModify: $(date --utc +%Y%m%d%H%M%SZ)
duration: $((24*2592000))
extension: 2.5.29.35
extension: 1.3.6.1.5.5.7.1.1
extension: 2.5.29.37
extension: 2.5.29.15
issuedBy: admin
issuerName: CN=Certificate Authority,O=TESTDOMAIN.TEST
metaInfo: profileId:caInternalAuthDRMstorageCert
notAfter: $NOTAFTER
notBefore: $(date --utc +%Y%m%d%H%M%SZ)
publicKeyData:: $PUB_KEY
serialno: 0${#SERIAL}$SERIAL
signingAlgorithmId: 1.2.840.113549.1.1.11
subjectName: $pki_storage_subject_dn
userCertificate;binary:: $CERT
version: 2
EOF
echo "ldapadd $SERIAL $pki_storage_nickname ->" $?

${DEBUG} && {
echo "----------------------------------------"
echo "Выпуск KRA Audit Signing Certificate"
echo "----------------------------------------"
echo pki_audit_group = $pki_audit_group # pkiaudit
echo pki_audit_signing_key_algorithm = $pki_audit_signing_key_algorithm #SHA256withRSA
echo pki_audit_signing_key_size = $pki_audit_signing_key_size #2048
echo pki_audit_signing_key_type = $pki_audit_signing_key_type #rsa
echo pki_audit_signing_nickname = $pki_audit_signing_nickname #auditSigningCert cert-pki-kra
echo pki_audit_signing_signing_algorithm = $pki_audit_signing_signing_algorithm # SHA256withRSA
echo pki_audit_signing_subject_dn = $pki_audit_signing_subject_dn #cn=KRA Audit,O=TESTDOMAIN.TEST
echo pki_audit_signing_token = $pki_audit_signing_token #internal
}

SERIAL=$((1+$(ldapsearch -L -D "$pki_ds_bind_dn" -w $pki_ds_password -H ldap://$pki_ds_hostname:$pki_ds_ldap_port -b ou=certificateRepository,ou=ca,o=ipaca -s one | grep cn: | tail -1 | cut -d ':' -f2)))

echo -e "y\n${CA_SKID}\n\n\n\n2\n7\n${OCSP}\n\n\n\n" | \
  certutil -S -d /etc/pki/astra-ca/nssdb -f /etc/pki/astra-ca/nssdb/pwdfile.txt \
    -z /etc/pki/astra-ca/nssdb/noisefile.txt \
    -s "$pki_audit_signing_subject_dn" \
    -c "$CA_NICKNAME" \
    -n "$pki_audit_signing_nickname" \
    -h "$pki_audit_signing_token" \
    -k "$pki_audit_signing_key_type" \
    -g "$pki_audit_signing_key_size" \
    -Z ${pki_audit_signing_key_algorithm/with*/} \
    -v 24 \
    -m $SERIAL \
    --keyUsage critical,digitalSignature,nonRepudiation \
    -3 \
    --extAIA \
    -t u,u,Pu
echo "certutil -S audit ->" $?

CERT=$(certutil -L -d /etc/pki/astra-ca/nssdb/ -n "auditSigningCert cert-pki-kra" -a  | tee /dev/shm/cert.crt | grep -v CERTIFICATE | tr -d '\r\n')
PUBKEY=$(openssl x509 -in /dev/shm/cert.crt -pubkey -noout | grep -v KEY | tr -d '\r\n')
#NOTAFTER=$(date --utc --date=@$(($(date +%s)+24*2592000)) +%Y%m%d%H%M%SZ)
NOTAFTER=`date --utc --date="$(openssl x509 -in /dev/shm/cert.crt -enddate -noout | cut -d'=' -f2)" +%Y%m%d%H%M%SZ`
ldapadd -v -D "$pki_ds_bind_dn" -w $pki_ds_password -H ldap://$pki_ds_hostname:$pki_ds_ldap_port << EOF
dn: cn=$SERIAL,ou=certificateRepository,ou=ca,o=ipaca
objectClass: top
objectClass: certificateRecord
algorithmId: 1.2.840.113549.1.1.1
autoRenew: ENABLED
certStatus: VALID
dateOfCreate: $(date --utc +%Y%m%d%H%M%SZ)
dateOfModify: $(date --utc +%Y%m%d%H%M%SZ)
duration: $((24*2592000))
extension: 2.5.29.35
extension: 2.5.29.15
extension: 1.3.6.1.5.5.7.1.1
issuedBy: admin
issuerName: CN=Certificate Authority,O=TESTDOMAIN.TEST
metaInfo: profileId:caInternalAuthAuditSigningCert
notAfter: $NOTAFTER
notBefore: $(date --utc +%Y%m%d%H%M%SZ)
publicKeyData:: $PUBKEY
serialno: 0${#SERIAL}$SERIAL
signingAlgorithmId: 1.2.840.113549.1.1.11
subjectName: $pki_audit_signing_subject_dn
userCertificate;binary:: $CERT
version: 2
EOF
echo "ldapadd $SERIAL $pki_audit_signing_nickname: ->" $?


# Резервная копия БД
pk12util -o /root/kracert.p12 -d /etc/pki/astra-ca/nssdb -n "caSigningCert cert-pki-ca" -k /etc/pki/astra-ca/nssdb/pwdfile.txt -W $pki_client_pkcs12_password
echo "pk12util caSigningCert ->" $?

ln -s /root/kracert.p12 /var/lib/pki/pki-tomcat/alias/kra_backup_keys.p12

${DEBUG} && {
echo "----------------------------------------"
echo "             KRA DB LDAP"
echo "----------------------------------------"
echo pki_ds_base_dn: $pki_ds_base_dn # o=kra,o=ipaca
echo pki_ds_bind_dn: $pki_ds_bind_dn # cn=Directory Manager
echo pki_ds_password: $pki_ds_password # 1..8
echo pki_ds_hostname: $pki_ds_hostname # ipasrv.testdomain.test
echo pki_ds_ldap_port: $pki_ds_ldap_port # 389
}

ldapadd -v -D "$pki_ds_bind_dn" -w $pki_ds_password -H ldap://$pki_ds_hostname:$pki_ds_ldap_port << EOF
dn: $pki_ds_base_dn
objectClass: top
objectClass: organization
o: kra
EOF
echo "ldapadd $pki_ds_base_dn: ->" $?

sed -e "s/{rootSuffix}/$pki_ds_base_dn/g" /etc/pki/kra/db.ldif | ldapadd -v -D "$pki_ds_bind_dn" -w $pki_ds_password
echo "ldapadd db.ldif ->" $?

sed -e "s/{rootSuffix}/$pki_ds_base_dn/g" /etc/pki/kra/acl.ldif | ldapadd -v -D "$pki_ds_bind_dn" -w $pki_ds_password
echo "ldapadd acl.ldif ->" $?

mv /var/log/pkispawn.log /var/log/pkispawn_${SUBSYSTEM}.log

fi
