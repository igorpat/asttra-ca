#!/usr/bin/python3

"""Библиотека функций для работы с LDAP"""

import os
import time
import logging
import uuid
from base64 import b64encode, b64decode
import ldap
import astra_ca.mod_x509 as mod_x509
import astra_ca.mod_nss as mod_nss

logger = logging.getLogger(os.path.basename(__file__))

#LDAP_PASS = '12345678'
LDAP_DB = None

def ldap_db_init(func):
    """Инициализация подключения к базе данных LDAP"""
    def wrapper(*args, **kwargs):
        global LDAP_DB
        LDAP_DB = ldap.initialize('ldap://localhost:389')
        LDAP_DB.bind_s('cn=Directory Manager', open("/etc/pki/astra-ca/ldap_pass.conf").read().rstrip())
        return func(*args, **kwargs)
    return wrapper

@ldap_db_init
def get_whoami():
    """Тестовая функция"""
    result = None
    for i in range(10):
        try:
            logger.debug("@@@ get_whoami: %s", i)
            result = LDAP_DB.whoami_s()
        except:
            logger.debug("@@@ exception: %s", i)
            if 'LDAP_DB' in globals():
                LDAP_DB.unbind_s()
        else:
            break
    logger.debug("@@@ get_whoami: %s", result)
    return result

@ldap_db_init
def get_csr_entry(csr_id: str) -> dict:
    """Получить из LDAP запись запроса на выпуск сертификата"""
    attr_lst = ['cn', 'extdata-subject', 'extdata-cert-005frequest', 'extdata-cert--005frequest--005ftype',
                'requestState', 'extdata-profileid', 'dateOfCreate', 'dateOfModify', 'extdata-profileapprovedby']
    csr_lst = LDAP_DB.search_s("cn=" + csr_id + ",ou=ca,ou=requests,o=ipaca", ldap.SCOPE_BASE, attrlist=attr_lst) # [('cn=1,ou=ca,ou=requests,o=ipaca', {'cn': [b'1'], 'extdata-subject': [b'CN=IPA RA,O=TESTDO
    if csr_lst:
        result = csr_lst[0][-1] # {'cn': [b'1'], 'extdata-subject': [b'CN=IPA RA,O=TESTDOMAIN.TEST'], 'extdata-cert-005frequest': [b'-----BEGIN
    else:
        result = None
    return result

@ldap_db_init
def get_parent_ca():
    """Найти родительский для других центр авторизации"""
    basedn = "ou=authorities,ou=ca,o=ipaca"
    cas = LDAP_DB.search_s(basedn, ldap.SCOPE_ONELEVEL)
    result = None
    for ca in cas:
        pd = ca[1].get('authorityParentDN')
        if pd is None:
            result = ca[1]['authorityDN'][0], ca[1]['authorityID'][0] # (b'CN=Certificate Authority,O=TESTDOMAIN.TEST', b'bf2bf802-43c4-4cd8-ac09-5bd0b47b2023')
            break
    return result

@ldap_db_init
def get_ca_lst():
    """ Вывести список центров авторизации"""
    ca_lst = LDAP_DB.search_s('ou=authorities,ou=ca,o=ipaca', ldap.SCOPE_ONELEVEL)
    result = []
    for ca in ca_lst:
        authority = {}
        authority['isHostAuthority'] = True if ca.get('authorityDN')[-1] == b"CN=Certificate Authority,O=TESTDOMAIN.TEST" else False,
        if ca[1].get('authorityID'): authority['id'] = ca[1]['authorityID'][-1].decode()
        if ca[1].get('authorityParentDN'): authority['issuerDN'] = ca[1]['authorityParentDN'][-1].decode()
        if ca[1].get('authoritySerial'): authority['serial'] = ca[1]['authoritySerial'][-1].decode()
        if ca[1].get('authorityDN'): authority['dn'] = ca[1]['authorityDN'][-1].decode()
        if ca[1].get('authorityEnabled'): authority['enabled'] = ca[1]['authorityEnabled'][-1].decode().lower()
        if ca[1].get('description'): authority['description'] = ca[1].get('description')[-1].decode()
        authority['ready'] = 'true' # TODO: не понятно откуда брать ready. В ЛДАП не нашел, может в nss
        result.append(authority)
    return result

def _get_seconds(time_str, inform='%Y%m%d%H%M%SZ'): # '20250416110305Z' -> 1744790585
    """Преобзразование форматной строки времени в кол-во секунд с начала эпохи"""
    t = time.strptime(str(time_str), inform) # -> time.struct_time(tm_year=2025, tm_mon=4, tm_mday=16, tm_hour=11, tm_min=3, tm_sec=5, tm_wday=2, tm_yday=106, tm_isdst=-1)
    return int(time.mktime(t))

def _get_cur_ztime(outform='%Y%m%d%H%M%SZ'):
    """Получени форматной строки текущего всемирного координированного времени (UTC)"""
    return time.strftime(outform, time.gmtime())

def _convert_time(time_str, inform="%Y-%m-%d %H:%M:%S", outform="%Y%m%d%H%M%SZ"):
    """Изменение формата представления времени"""
    t = time.strptime(str(time_str), inform)
    return time.strftime(outform, t)
    #Функция заменена на библиотечный вызов strftime


@ldap_db_init
def get_certs(subject_name=None): # ipa cert-find
    """Вернуть список сертификатов"""
    if subject_name:
        filt = "(&(objectClass=certificateRecord)(subjectName=" + subject_name + "*))"
        attr_lst = ['cn', 'issuedBy', 'dateOfCreate', 'algorithmId', 'issuerName', 'notAfter', 'notBefore', 'certStatus', 'subjectName', 'userCertificate', 'version']
    else:
        filt = 'objectClass=certificateRecord'
        attr_lst = ['cn', 'issuedBy', 'issuerName', 'notAfter', 'notBefore', 'certStatus', 'subjectName']
    logger.debug("@@@1 get_certs filt: %s", filt)
    list_certs = LDAP_DB.search_s('ou=certificateRepository,ou=ca,o=ipaca', ldap.SCOPE_ONELEVEL, filt, attrlist=attr_lst)
    outdict = {"total": len(list_certs), "entries": []}
    for cert in list_certs:
        logger.debug("@@@2 cert: %s", cert)
        if filt == 'objectClass=certificateRecord':
            certdict = {
                "id": hex(int(cert[1]['cn'][-1].decode())),
                "IssuedBy": cert[1]['issuedBy'][-1].decode(),
                "IssuerDN": cert[1]['issuerName'][-1].decode(),
                "Status": cert[1]['certStatus'][-1].decode(),
                "SubjectDN": cert[1]['subjectName'][-1].decode(),
                "NotValidAfter": _get_seconds(cert[1]['notAfter'][-1].decode()),
                "NotValidBefore": _get_seconds(cert[1]['notBefore'][-1].decode())}
        else:
            certdict = {
                "id": hex(int(cert[1]['cn'][-1].decode())),
                "IssuedBy": cert[1]['issuedBy'][-1].decode(),
                "IssuedOn": _get_seconds(cert[1]['dateOfCreate'][-1].decode()),
                "IssuerDN": cert[1]['issuerName'][-1].decode(),
                "KeyAlgorithmOID": cert[1]['algorithmId'][-1].decode(),
                "KeyLength": mod_x509.get_cert_key_len(cert[1]['userCertificate;binary'][-1]),
                "NotValidAfter": _get_seconds(cert[1]['notAfter'][-1].decode()),
                "NotValidBefore": _get_seconds(cert[1]['notBefore'][-1].decode()),
                "Status": cert[1]['certStatus'][-1].decode(),
                "SubjectDN": cert[1]['subjectName'][-1].decode(),
                "Type": "X.509",
                "Version": cert[1]['version'][-1].decode()}
        outdict["entries"].append(certdict)
    logger.debug("@@@3 get_certs: %s", outdict)
    return outdict

@ldap_db_init
def get_next_req_id() -> int:
    """Определить очередной номер запроса на выпуск сертификата"""
    filt = 'objectClass=request'
    attr_lst = ['cn', 'requestId']
    req_lst = LDAP_DB.search_s('ou=ca,ou=requests,o=ipaca', ldap.SCOPE_ONELEVEL, filt, attrlist=attr_lst)
    ## вып. TODO чтобы очередной номер вычислялся не по кол-ву уже имеющихся сертификатов, а на 1 больше чем с максимальным номером
    if req_lst == []:
        result = 1
    else:
        result = int(req_lst[-1][-1]['cn'][-1].decode()) + 1
    #return len(req_lst) + 10
    return result

@ldap_db_init
def _get_cert_entry(cert_sn, *attr_lst):
    """Найти в LDAP сертификат по серийному номеру и вернуть в виде словаря его атрибутов"""
    #attr_lst = ['cn', 'userCertificate', 'revInfo', 'metaInfo']
    #attr_lst = ['cn', 'userCertificate', 'revInfo', 'metaInfo', 'issuerName', 'subjectName','notBefore', 'notAfter', 'certStatus']
    filt = '(&(cn=' + cert_sn + ')(objectClass=certificateRecord))'
    #logger.info("@@@ filt: %s", filt)
    list_certs = LDAP_DB.search_s('ou=certificateRepository,ou=ca,o=ipaca', ldap.SCOPE_ONELEVEL, filt, attrlist=attr_lst)
    if list_certs:
        logger.debug("@@@ cert: %s", list_certs)
        result = list_certs[0][1]
    else:
        raise ValueError("* Cert with s/n %s not found!" % cert_sn)
    return result

@ldap_db_init
def get_request_entry(request_id: str, *attr_lst) -> dict:
    """Найти в LDAP запрос по Id и вернуть в виде словаря его атрибутов
    attr_lst: [cn, extdata-profileapprovedby, extdata-requeststatus, requestType, requestState, .... ]
    """
    filt = 'objectClass=request'
    try:
        entry_lst = LDAP_DB.search_s('cn=%s,ou=ca,ou=requests,o=ipaca' % request_id, ldap.SCOPE_BASE, filt, attrlist=attr_lst)
        result = entry_lst[0][1]
    except ldap.NO_SUCH_OBJECT:
        result = False
    logger.debug("@@@ entry_dct: %s", result) # {'requestType': [b'enrollment'], 'requestState': [b'complete']}
    return result

@ldap_db_init
def get_serial_by_request(request_id: str) -> str:
    attr_lst = ['cn']
    filt = '(&(metaInfo=requestId:' + request_id +')(objectClass=certificateRecord))'
    cert_lst = LDAP_DB.search_s('ou=certificateRepository,ou=ca,o=ipaca', ldap.SCOPE_ONELEVEL, filt, attrlist=attr_lst)
    logger.debug("@@@ cert_lst: %s", cert_lst)
    if cert_lst:
        return cert_lst[-1][-1]['cn'][-1].decode()

@ldap_db_init
def get_request_by_serial(serial: str) -> str:
    """По серийному номеру сертификата найти номер запроса на его выпуск"""
    cert_dct = _get_cert_entry(serial, 'cn', 'metaInfo')
    logger.debug("@@@- cert_lst: %s", cert_dct) # {'cn': [b'15'], 'metaInfo': [b'profileId:caIPAserviceCert', b'requestId:5']}
    for item in cert_dct.get('metaInfo'):
        if b"requestId:" in item:
            return item.split(b':')[1].decode()


@ldap_db_init
def get_cert_by_request_id(request_id: str, outform="DER") -> bytes:
    """Найти в LDAP сертификат по requestId"""
    attr_lst = ['cn', 'userCertificate', 'metaInfo', 'notAfter', 'notBefore']
    filt = '(&(metaInfo=requestId:' + request_id +')(objectClass=certificateRecord))'
    cert_lst = LDAP_DB.search_s('ou=certificateRepository,ou=ca,o=ipaca', ldap.SCOPE_ONELEVEL, filt, attrlist=attr_lst)
    if cert_lst:
        if outform == "base64":
            logger.info("@@@ b64: %s", b64encode(cert_lst[0][1]['userCertificate;binary'][-1])) # b'MIIDCzCCAfOgAwIBAgIBATANBgkqhkiG9w0BAQsF....
            result = b64encode(cert_lst[0][1]['userCertificate;binary'][-1])
        elif outform == "PEM":
            der = cert_lst[0][1]['userCertificate;binary'][-1]
            result = mod_x509.cert_der2pem(der)
            logger.info("@@@ pem: %s", result)
        else:
            result = cert_lst[0][1]['userCertificate;binary'][-1]
    else:
        raise ValueError("E: Cert with requestId %s not found!" % request_id)
    return result

def _get_revocation_reason_id(rev_reason):
    """По названию причины отзыва сертификата получить её номер"""
    rev_reasons_lst = ["UNSPECIFIED", "KEY_COMPROMISE", "CA_COMPROMISE", "AFFILIATION_CHANGED", "SUPERSEDED", 
                   "CESSATION_OF_OPERATION", "CERTIFICATE_HOLD", "REMOVE_FROM_CRL",  "PRIVILEGE_WITHDRAWN", "AA_COMPROMISE"]
    return rev_reasons_lst.index(rev_reason.upper())

@ldap_db_init
def revoke_cert(serial_number, revocation_reason):
    """Отозвать сертификат"""
    cur_time = time.strftime('%Y%m%d%H%M%SZ')
    cert_dict = _get_cert_entry(serial_number, 'cn', 'revInfo')
    if not cert_dict:
        return False, "Certificate ID %x not found" % int(serial_number), "404 Not Found"
    if "CRLReasonExtension=" in cert_dict.get('revInfo', [b''])[-1].decode():
        return False, "E: Certificate s/n %s already revoced. %s" % (serial_number, cert_dict['revInfo'][-1].decode()), "400 Bad Request"
    dn = 'cn=' + serial_number + ',ou=certificateRepository,ou=ca,o=ipaca'
    rev_reason_id = _get_revocation_reason_id(revocation_reason)
    rev_info = "%s;CRLReasonExtension=%s" % (cur_time, rev_reason_id)
    mod_lst = [(ldap.MOD_REPLACE, 'revokedBy', b'ipara'),
               (ldap.MOD_REPLACE, 'revokedOn', cur_time.encode()),
               (ldap.MOD_REPLACE, 'revInfo', rev_info.encode()),
               (ldap.MOD_REPLACE, 'certStatus', b'REVOKED')]
    try:
        LDAP_DB.modify_s(dn, mod_lst)
        return True, "", "200 OK"
    except Exception as e:
        logger.error("@@@ E: %s", e)
        return False, e.args[0]['desc'], "500 Internal Server Error"

@ldap_db_init
def unrevoke_cert(serial_number):
    """Отменить отзыв сертификата
       (должно работать только для сертификатов с причиной отзыва "приостановка действия" (6) CERTIFICATE_HOLD)
       cert_remove_hold
    """
    cert_dict = _get_cert_entry(serial_number, 'revInfo', 'certStatus')
    if not cert_dict:
        return False, "Certificate ID 0x%x not found" % int(serial_number), "404 Not Found"
    if cert_dict.get('certStatus', [b''])[-1].decode() != 'REVOKED':
        return False, "Certificate ID 0x%x is not been revoked" % int(serial_number), "400 Bad Request"
    if "CRLReasonExtension=6" not in cert_dict.get('revInfo', [b''])[-1].decode():
        return False, "Certificate ID 0x%x could not be unrevoked" % int(serial_number), "400 Bad Request"
    dn = 'cn=' + serial_number + ',ou=certificateRepository,ou=ca,o=ipaca'
    mod_lst = [(ldap.MOD_REPLACE, 'revokedBy', None),
               (ldap.MOD_REPLACE, 'revokedOn', None),
               (ldap.MOD_REPLACE, 'revInfo', None),
               (ldap.MOD_REPLACE, 'certStatus', b'VALID')]
    try:
        LDAP_DB.modify_s(dn, mod_lst)
        return True, "", "200 OK"
    except Exception as e:
        logger.error("@@@ E: %s", e)
        return False, e.args[0]['desc'], "500 Internal Server Error"

def _get_dn_str(name_obj):
    """Получить строку DN из объекта cryptography.x509.Name (в которой хранятся issuer и subject"""
    rdn_lst = []
    for i in reversed(name_obj.rdns):
        if 'CN=' in i.rfc4514_string() or 'O=' in i.rfc4514_string():
            rdn_lst.append(i.rfc4514_string())
    if rdn_lst:
        result = ",".join(rdn_lst)
    else:
        raise ValueError("E: No getting DN from name_obj")
    return result

def _get_ext_oids(cert_extensions):
    oid_lst = []
    for ext in cert_extensions:
        oid_lst.append(ext.oid.dotted_string.encode())
    return oid_lst

@ldap_db_init
def insert_cert_request(request_id, req_pem, profile_id, remote_ip, request_type, issuer_id):
    """Вставить в БД LDAP запись от полученном запросе на выпуск сертификата"""
    csr_obj = mod_x509.get_csr_obj(req_pem)
    pub_key = mod_x509.get_public_bytes_b64(req_pem)
    subject = csr_obj.subject.rfc4514_string()
    cn = subject.split("=")[-1]
    subject_b64 = mod_x509.get_subject_public_bytes_b64(csr_obj) # b64encode(csr_obj.subject.public_bytes(backend=default_backend()))
    date = _get_cur_ztime()
    dn = "cn=%d,ou=ca,ou=requests,o=ipaca" % request_id
    add_lst = [("cn", str(request_id).encode()),
               ("objectClass", b"top"),
               ("objectClass", b"request"),
               ("objectClass", b"extensibleObject"),
               ("dateOfCreate", date.encode()),
               ("dateOfModify", date.encode()),
               ("extdata-cert-005frequest", req_pem.encode()),
               ("extdata-cert--005frequest--005ftype", request_type.encode()),
               ("extdata-profileid", profile_id.encode()),
               ("extdata-profileapprovedby", b'admin'),
               ("extdata-profileremoteaddr", remote_ip.encode()),
               ("extdata-req--005fauthority--005fid", issuer_id.encode()),
               ("extdata-req--005fkey", pub_key),
               ("extdata-req-005fsubject--005fname00992ecn", cn.encode()),
               ("extdata-req-005fsubject--005fname", subject_b64),
               ("extdata-subject", subject.encode()),
               ("requestId", str(request_id).encode()),
               ("requestState", b'complete'),
               ("requestType", b'enrollment')]
    LDAP_DB.add_s(dn, add_lst)
    return subject

@ldap_db_init
def insert_revoke_request(request_type:str, revocation_reason:str="", msg:str=""):
    # request_type: revocation, unrevocation
    request_id = get_next_req_id()
    dn = "cn=%d,ou=ca,ou=requests,o=ipaca" % request_id
    date = _get_cur_ztime()
    add_lst = [("cn", str(request_id).encode()),
               ("objectClass", b"top"),
               ("objectClass", b"request"),
               ("objectClass", b"extensibleObject"),
               ("dateOfCreate", date.encode()),
               ("dateOfModify", date.encode()),
               ("extdata-requestid", str(request_id).encode()),
               ("extdata-updatedby", b"ipara"),
               ("requestId", str(request_id).encode()),
               ("requestState", b'complete'),
               ("requestType", request_type.encode())]
    if request_type == "revocation":
        rev_reason_id = _get_revocation_reason_id(revocation_reason)
        add_lst.append(("extdata-revocationreason", str(rev_reason_id).encode()))
    if msg:
        add_lst.append(("extdata-error", msg.encode()))
    LDAP_DB.add_s(dn, add_lst)
    return request_id

@ldap_db_init
def insert_cert_in_csr_entry(request_id: int, cert_b64: bytes):
    """Вставить выпущенный сертификат в запись запроса"""
    dn = "cn=%d,ou=ca,ou=requests,o=ipaca" % request_id
    modlist = [(ldap.MOD_ADD, "extdata-req--005fissued--005fcert", cert_b64)]
    return LDAP_DB.modify_s(dn, modlist)

@ldap_db_init
def get_auth_nick(auth_uuid):
    """По uuid CA найти никнейм его сертификата в БД LDAP"""
    attr_lst = ['cn', 'authorityKeyNickname']
    filt = 'objectClass=authority'
    logger.debug("@@@ auth_dn: %s", 'cn=%s,ou=authorities,ou=ca,o=ipaca' % auth_uuid)
    authority = LDAP_DB.search_s('cn=%s,ou=authorities,ou=ca,o=ipaca' % auth_uuid, ldap.SCOPE_BASE, filt, attrlist=attr_lst)
    logger.debug("@@@ authority: %s", authority)
    return authority[0][1]['authorityKeyNickname'][-1].decode()

@ldap_db_init
def get_auth_uuid(auth_nick):
    """По никнейму CA найти его UUID"""
    attr_lst = ['cn', 'authorityKeyNickname']
    filt = 'objectClass=authority'
    authority = LDAP_DB.search_s('cn=%,ou=authorities,ou=ca,o=ipaca' % auth_uuid, ldap.SCOPE_ONELEVEL, filt, attrlist=attr_lst)
    logger.debug("@@@ authority: %s", authority)
    return authority[0][1]['authorityKeyNickname'][-1].decode()


@ldap_db_init
def insert_authority(nickname:str, auth_uuid:str, subject:str, parent_id:str, serial:str, authority_key_host:str):
    """Вставить запись об authority"""
    dn = "cn=%s,ou=authorities,ou=ca,o=ipaca" % auth_uuid
    logger.info("@@@ parent_id: %s serial type: %s", parent_id, type(serial))
    add_lst = [('authorityDN', subject.encode()),
               ('authorityEnabled', b'TRUE'),
               ('authorityID', auth_uuid.encode()),
               ('authorityKeyNickname', nickname.encode()),
               ('cn', auth_uuid.encode()),
               ('objectClass', b'authority'),
               ('objectClass', b'top'),
               ('authorityParentDN', b'CN=Certificate Authority,O=TESTDOMAIN.TEST'),
               ('authorityParentID', parent_id.encode()), #b'92a9e1d5-959b-3a83-9178-6a267cafec1d'),
               ('authoritySerial', str(serial).encode()),
               ('authorityKeyHost', authority_key_host.encode())]
    LDAP_DB.add_s(dn, add_lst)

@ldap_db_init
def insert_host_authority(subject: str, serial:int, descr: str):
    """Вставить запись об host-authority"""
    authority_uuid = str(uuid.uuid3(uuid.NAMESPACE_X500, subject))
    dn = "cn=%s,ou=authorities,ou=ca,o=ipaca" % authority_uuid
    add_lst = [('authorityDN', subject.encode()),
               ('authorityEnabled', b'TRUE'),
               ('authorityID', authority_uuid.encode()),
               ('authorityKeyNickname', b'caSigningCert cert-pki-ca'),
               ('cn', authority_uuid.encode()),
               ('description', descr.encode()),
               ('authoritySerial', str(serial).encode()),
               ('objectClass', b'authority'),
               ('objectClass', b'top')]
    LDAP_DB.add_s(dn, add_lst)
    return authority_uuid

@ldap_db_init
def get_auth_data(authority_uuid: str):
    dn = "cn=%s,ou=authorities,ou=ca,o=ipaca" % authority_uuid
    filt = 'objectClass=authority'
    auth_lst = LDAP_DB.search_s(dn, ldap.SCOPE_BASE, filt)
    return auth_lst[-1][-1]

@ldap_db_init
def enable_disable_ca(ca_uuid:str, action:str) -> dict:
    """Включить или отключить центр сертификации (ipa ca-enable, ipa ca-disable)
       action: "enable", "disable"
    """
    dn = "cn=%s,ou=authorities,ou=ca,o=ipaca" % ca_uuid
    data = get_auth_data(ca_uuid)
    #logger.info("@@@ data: %s", data)
    if action == "disable":
        mod_lst = [(ldap.MOD_REPLACE, 'authorityEnabled', b'FALSE')]
    elif action == "enable":
        mod_lst = [(ldap.MOD_REPLACE, 'authorityEnabled', b'TRUE')]
    else:
        msg = "Invalid action value:" + action
        raise ValueError(msg)
    LDAP_DB.modify_s(dn, mod_lst)
    result = dict(isHostAuthority = True if data['authorityParentID'][-1] == b'Host authority' else False,
                id = data['authorityID'][-1].decode(),
                issuerDN = data.get('authorityParentDN', [b""])[-1].decode(),
                serial = data['authoritySerial'][-1].decode(),
                dn = data['authorityDN'][-1].decode(),
                enabled = True if data['authorityEnabled'][-1].decode().upper() == 'TRUE' else False,
                description = data['authorityParentID'][-1].decode(),
                ready = True)
    return result

#@ldap_db_init
#def insert_authority(auth_dn):
#    """Добавить новый подчиненный центр сертификации (sub-CA)
#       https://www.freeipa.org/page/V4/Sub-CAs
#       TODO: доделать по-честному
#    """
#    uid = str(uuid.uuid1())
#    dn = "cn=%s,ou=authorities,ou=ca,o=ipaca" % uid
#    add_lst = [("authorityDN", auth_dn.encode()),
#               ("authorityEnabled", b"TRUE"),
#               ("authorityID", uid.encode()),
#               ("authorityKeyNickname", b"caSigningCert cert-pki-ca"),
#               ("objectClass", b"top"),
#               ("objectClass", b"authority"),
#               ("authorityKeyHost", b"ipasrv.testdomain.test:443"),
#               ("authorityParentDN", b"CN=Certificate Authority,O=TESTDOMAIN.TEST"),
#               ("authorityParentId", b"bf2bf802-43c4-4cd8-ac09-5bd0b47b2023"),
#               ("authoritySerial", b'100'),
#              ]
#    LDAP_DB.add_s(dn, add_lst)
#    return uid

@ldap_db_init
def insert_cert(serial_number, cert_pem, req_id, profile_id):
    """ipa cert-request"""
    dn = 'cn=%d,ou=certificateRepository,ou=ca,o=ipaca' % serial_number
    cert_obj = mod_x509.get_cert_obj(cert_pem, "PEM")
    serial_number = cert_obj.serial_number
    algorithm_id = cert_obj.signature_algorithm_oid.dotted_string
    #date_of_create = _convert_time(cert_obj.not_valid_before)
    date_of_create = cert_obj.not_valid_before_utc.strftime("%Y%m%d%H%M%SZ")
    #date_of_valid = _convert_time(cert_obj.not_valid_after)
    date_of_valid = cert_obj.not_valid_after_utc.strftime("%Y%m%d%H%M%SZ")
    duration = _get_seconds(date_of_valid) - _get_seconds(date_of_create)
    #public_key_data = cert_obj.public_bytes(serialization.Encoding.DER)
    public_key_data_lst = cert_pem.decode().split('\n')[1:-2]
    public_key_data = b64decode("".join(public_key_data_lst))
    issuer_name = _get_dn_str(cert_obj.issuer)
    subject_name = _get_dn_str(cert_obj.subject)
    version = cert_obj.version.value
    profile_id = "profileId:%s" % profile_id
    request_id = "requestId:%d" % req_id
    ext_lst = _get_ext_oids(cert_obj.extensions)

    add_lst = [("cn", str(serial_number).encode()),
               ("objectClass", b"top"),
               ("objectClass", b"certificateRecord"),
               ("algorithmId", b"1.2.840.113549.1.1.1"), # RSA encryption
               ("autoRenew", b"ENABLED"),
               ("certStatus", b"VALID"),
               ("dateOfCreate", date_of_create.encode()),
               ("dateOfModify", date_of_create.encode()),
               ("duration", str(duration).encode()),
               ("extension", ext_lst),
               ("issuedBy", b"ipara"),
               ("issuerName", issuer_name.encode()),
               ("metaInfo", [profile_id.encode(), request_id.encode()]),
               ("notAfter", date_of_valid.encode()),
               ("notBefore", date_of_create.encode()),
               ("publicKeyData", [public_key_data]),
               ("serialno", ("%02d%d" % (len(str(serial_number)), serial_number)).encode()),
               ("signingAlgorithmId", algorithm_id.encode()),
               ("subjectName", subject_name.encode()),
               ("userCertificate;binary", [public_key_data]),
               ("version", str(version).encode())]
    logger.info("@@@ %s %s", dn, add_lst) # cn=3,ou=certificateRepository,ou=ca,o=ipaca [('cn', b'3'), ('objectClass', b'to...
    return LDAP_DB.add_s(dn, add_lst)

@ldap_db_init
def insert_ca_cert(cert:bytes, subject:str, serial_number:int, valid:int, profile_id:str):
    """ipa cert-request"""
    dn = 'cn=%d,ou=certificateRepository,ou=ca,o=ipaca' % serial_number
    profile_id = "profileId:%s" % profile_id
    date_of_create =  _get_cur_ztime()
    duration = valid * 2628000 # 365 / 12 * 24 * 60 * 60
    not_after = time.strftime('%Y%m%d%H%M%SZ', time.gmtime(time.mktime(time.gmtime()) + duration))
    add_lst = [("cn", str(serial_number).encode()),
               ("objectClass", b"top"),
               ("objectClass", b"certificateRecord"),
               ("algorithmId", b"1.2.840.113549.1.1.1"), # RSA encryption
               ("autoRenew", b"ENABLED"),
               ("certStatus", b"VALID"),
               ("dateOfCreate", date_of_create.encode()),
               ("dateOfModify", date_of_create.encode()),
               ("duration", str(duration).encode()),
               ("notAfter", not_after.encode()),
               ("notBefore", date_of_create.encode()),
               ("issuedBy", b"ipara"),
               ("issuerName", b"CN=Certificate Authority,O=TESTDOMAIN.TEST"),
               ("metaInfo", [profile_id.encode(), b'0']),
               ("serialno", ("%02d%d" % (len(str(serial_number)), serial_number)).encode()),
               ("signingAlgorithmId", b"1.2.840.113549.1.1.1"),
               ("subjectName", subject.encode()),
               ("userCertificate;binary", cert),
               ("version", b"2")]
    logger.info("@@@ %s %s", dn, add_lst) # cn=3,ou=certificateRepository,ou=ca,o=ipaca [('cn', b'3'), ('objectClass', b'to...
    return LDAP_DB.add_s(dn, add_lst)


@ldap_db_init
def get_cert_xml(serial_number): # 1.7
    """ipa cert-show 1.7"""
    logger.debug("@@@ serial_number: %s", serial_number)
    cert_dict = _get_cert_entry(serial_number, 'userCertifcate')
    logger.debug("@@@ cert_dict: %s", cert_dict)
    cert_obj = mod_x509.get_cert_obj(cert_dict['userCertificate;binary'][-1])
    #cert_obj = mod_x509.get_cert_obj(cert_dict['userCertificate'][-1])
    # dir(cert_obj):
    # 'extensions', 'fingerprint', 'issuer', 'not_valid_after', 'not_valid_before', 'public_bytes', 'public_key', 'serial_number',
    # 'signature', 'signature_algorithm_oid', 'signature_hash_algorithm', 'subject', 'tbs_certificate_bytes', 'version']
    #logger.debug("--- cert_obj: %s", cert_obj.extensions)
    data = {}
    data['certFingerprint'] = str(mod_x509.get_cert_fingerprint(cert_obj))
    data['noCertImport'] = "true" # TODO: Что это?
    data['emailCert'] = "true"    # TODO: Что это?
    data['serialNumber'] = hex(cert_obj.serial_number)
    data['authorityId'] = "ca" # TODO: почему-то нигде не используется
    for item in cert_dict['metaInfo']:
        if b'requestId' in item:
            data['reqId'] = item.decode().split(':')[1]
            break
    # Без следующих закоментированных вещей вроде все работает
    #data['pkcs7ChainBase64'] = b64encode(mod_nss.get_cert_chain_pkcs7(cert_dict['userCertificate'][-1])).decode()
    #cert_pem = mod_x509.get_cert_pem(cert_obj)
    #data['certPrettyPrint'] = mod_x509.pretty_print(cert_pem)
    data['certChainBase64'] = b64encode(cert_dict['userCertificate;binary'][-1]).decode()
    #data['certChainBase64'] = b64encode(cert_dict['userCertificate'][-1]).decode()
    if cert_dict.get('revInfo'): # [b'20250411173935Z;CRLReasonExtension=0']
        data['revocationReason'] = int(cert_dict['revInfo'][-1].decode().split(';')[1].split('=')[1])
    #revocation reason may be one of:
    # 0 = UNSPECIFIED
    # 1 = KEY_COMPROMISE
    # 2 = CA_COMPROMISE
    # 3 = AFFILIATION_CHANGED
    # 4 = SUPERSEDED
    # 5 = CESSATION_OF_OPERATION
    # 6 = CERTIFICATE_HOLD
    # 8 = REMOVE_FROM_CRL
    # 9 = PRIVILEGE_WITHDRAWN
    # 10 = AA_COMPROMISE
    return {"xml": {"header": data}}

@ldap_db_init
def get_cert_data(serial_number, href):
    """ipa cert-show 1.8"""
    logger.debug("@@@- serial_number: %s", serial_number)
    cert_dict = _get_cert_entry(serial_number, 'cn', 'userCertificate', 'revInfo', 'metaInfo', 'issuerName',
                                'subjectName', 'notBefore', 'notAfter', 'certStatus', 'revokedBy', 'revokedOn', 'revInfo')
    logger.debug("@@@ cert_dict: %s", cert_dict)
    cert_obj = mod_x509.get_cert_obj(cert_dict['userCertificate;binary'][-1])
    data = dict(id = hex(int(cert_dict['cn'][-1].decode())),
                IssuerDN = cert_dict['issuerName'][-1].decode(),
                SubjectDN = cert_dict['subjectName'][-1].decode(),
                PrettyPrint = mod_x509.cert_pretty_print(cert_obj),
                Encoded = mod_x509.get_cert_pem(cert_obj).decode(),
                NotBefore = cert_dict['notBefore'][-1].decode(),
                NotAfter = cert_dict['notAfter'][-1].decode(),
                Status = cert_dict['certStatus'][-1].decode(),
                Nonce = '',
                Link = {'rel': 'self', 'href': href, 'type': 'application/xml'})
    if cert_dict.get('revokedOn'):
        data['RevokedOn'] = cert_dict['revokedOn'][-1].decode()
        data['RevokedBy'] = cert_dict['revokedBy'][-1].decode()
        data['RevocationReason'] = int(cert_dict['revInfo'][-1].decode().split(';')[1].split('=')[1])
    ca_chain_der = mod_nss.get_cert_chain(cert_uid="")
    chain_obj = [cert_obj]
    for der in ca_chain_der:
        chain_obj.append(mod_x509.get_cert_obj(der))
    logger.debug("@@@ chain_obj: %s", chain_obj)
    data['PKCS7CertChain'] = mod_x509.cert_chain2pkcs7(chain_obj, outform="base64").decode()
    logger.debug("@@@ data: %s", data)
    return data


@ldap_db_init
def get_next_serial() -> int:
    """Выдать очередной серийный номер сертификата"""
    filt = 'objectClass=certificateRecord'
    attr_lst = ['cn', 'serialno']
    serial_lst = LDAP_DB.search_s('ou=certificateRepository,ou=ca,o=ipaca', ldap.SCOPE_ONELEVEL, filt, attrlist=attr_lst)
    if serial_lst == []:
        result = 11
    else:
        result = int(serial_lst[-1][-1]['cn'][-1].decode()) + 1
    logger.debug("@@@ next serial: %s", result)
    #return len(serial_lst) + 10
    return result

@ldap_db_init
def del_auth(authority_uuid: str) -> bool:
    """Удалить центр авторизации"""
    auth_dn = "cn=%s,ou=authorities,ou=ca,o=ipaca" % authority_uuid
    filt = 'objectClass=authority'
    auth_lst = LDAP_DB.search_s(auth_dn, ldap.SCOPE_BASE, filt)
    serial = auth_lst[-1][1]['authoritySerial'][-1].decode()
    cert_dn = "cn=%s,ou=certificateRepository,ou=ca,o=ipaca" % serial
    LDAP_DB.delete_s(cert_dn)
    LDAP_DB.delete_s(auth_dn)



if __name__ == "__main__":
    print(get_whoami())
    #print(get_next_serial())
    #r = get_ca_lst()
    #del_auth("bc3503ee-e329-362d-a3f1-9da9e78350d8")
    print("---", get_request_by_serial('15'), "---")
