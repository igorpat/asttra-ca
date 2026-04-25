#!/usr/bin/python3

"""Библиотека функций обработки сертификатов NSS"""

import logging
import os
import subprocess
from base64 import b64encode
#import xmltodict
import nss.nss as nss
#import nss.error as error

import astra_ca.mod_x509 as mod_x509


logger = logging.getLogger(os.path.basename(__file__))

DB_PATH = "/etc/pki/astra-ca/nssdb"
PWD_FILE = "/etc/pki/astra-ca/nssdb/pwdfile.txt"
NOISE_FILE = "/etc/pki/astra-ca/nssdb/noisefile.txt"
NSS_DB = None

def nss_db_init(func):
    """Инициализация базы данных NSS"""
    def wrapper(*args, **kwargs):
        if not nss.nss_is_initialized():
            nss.nss_init(DB_PATH)
        global NSS_DB
        if NSS_DB is None:
            NSS_DB = nss.get_default_certdb()
        return func(*args, **kwargs)
    return wrapper

#@nss_db_init
#def get_cert_obj(cert_sn):
#    """Найти в NSS сертификат по серийному номеру и
#       вернуть его в виде объекта nss.SignedData для дальнейшей обработки"""
#    certs = nss.list_certs(1)
#    for cert in nss.list_certs(nss.PK11CertListAll):
#        logger.debug("&&& get_cert_obj(): serial_number %s", cert.serial_number)
#        if cert.serial_number == int(cert_sn):
#            return cert
#    else:
#        raise ValueError("--- No certificate ---")


# переехала в mod_ldap
#@nss_db_init
#def get_certs_xml(server_name):
#    """Вернуть список сертификатов в виде XML"""
#    logger.debug("=== get_certs_xml")
#    list_certs = nss.list_certs(1)
#    outdict = {"CertDataInfos": {"total": len(list_certs), "CertDataInfo": []}}
#    for cert in list_certs:
#        try:
#            status = "VALID" if bool(cert.verify_now(NSS_DB, True, 0)) else "INVALID"
#        except error.CertVerifyError:
#            status = "INVALID"
#        certdict =  {
#            "@id": hex(cert.serial_number),
#            "IssuedBy": "admin", # должны быть еще ipara, system. Понять откуда берутся
#            "IssuedOn": int(cert.valid_not_before) // 1000,
#            "IssuerDN": str(cert.issuer),
#            "KeyAlgorithmOID": nss.oid_dotted_decimal((cert.subject_public_key_info.algorithm.id_oid))[4:],
#            "KeyLength": cert.subject_public_key_info.public_key.rsa.modulus.len << 3,
#            "Link": {"@href": "https://%s/ca/rest/certs/%s" % (server_name, hex(cert.serial_number)),"@rel": "self"},
#            "NotValidAfter": int(cert.valid_not_after) // 1000,
#            "NotValidBefore": int(cert.valid_not_before) // 1000,
#            "Status": status,
#            "SubjectDN": str(cert.subject),
#            "Type": "X.509",
#            "Version": cert.version}
#        outdict["CertDataInfos"]["CertDataInfo"].append(certdict)
#    xml = xmltodict.unparse(outdict, short_empty_elements=True)
#    logger.debug("&&& xml %s", xml)
#    return xml

def der_to_hex(der: bytes) -> str:
    """Кодирует байтовую строку в шестнадцатиричную по 16 байт в строке"""
    return nss.data_to_hex(der, octets_per_line=16, separator=':') # 30:82:01:0A:02:82:01:01:00:A9:25:A4:83:F8:A8:99:\n6D ...

@nss_db_init
def get_nickname(uid=""):
    """По uid сертификата найти его никнейм в базе данных NSS.
    uid - уникальная строка, которая однозначно идентифицирует сертификат среди других никтеймов
    """
    if uid:
        cert_nns = nss.get_cert_nicknames(NSS_DB, nss.SEC_CERT_NICKNAMES_USER)
        for nn in cert_nns:
            if uid in nn:
                return nn
    else: # никнейм корневого центра CN=Certificate Authority,O=TESTDOMAIN.TEST
        return "caSigningCert cert-pki-ca"

#@nss_db_init
#def get_cert_chain_pem(cert):
#    """Получить цепочку сертификатов в формате PEM для cert, где cert это id сертификата или объект класса nss.Certificate"""
#    #logger.debug(f"&&& nsscerts.get_cert_chanin_pem(%s)", type(cert)) <class 'str'>
#    if type(cert) is nss.Certificate:
#        cert_obj = cert
#    else: # id
#        nickname = get_nickname(cert)
#        if nickname:
#            #logger.debug("&&& nickname %s", nickname) # &&& nickname caSigningCert cert-pki-ca c54356a1-9222-45b4-8d3f-91b8edaac1c4
#            cert_obj_tuple = nss.find_certs_from_nickname(nickname)
#            cert_obj = cert_obj_tuple[-1]
#        else:
#            raise ValueEroor("Пустой никнейм")
#    cert_obj_chain = cert_obj.get_cert_chain()
#    chain_pem = []
#    for cert_obj in cert_obj_chain:
#        #->pem = mod_x509.cert_der2pem(cert_obj.der_data)
#        si_obj = nss.SecItem(cert_obj.der_data) #->
#        #logger.debug("&&& %s", type(si_obj))
#        pem = si_obj.to_base64(pem_type="CERTIFICATE")
#        logger.debug("&&& %s", type(pem))
#        logger.debug("&&& %s", pem)
#        chain_pem.append(pem[0])
#    if len(chain_pem) == 0:
#        raise ValueError("Пустая цепочка сертификатов")
#    return chain_pem

@nss_db_init
def get_cert_chain(cert_uid: str) -> list:
    """По никнейму сертификата возвращает его цепочку сертификатов в виде списка объектов"""
    logger.info("&&& cert_uid: %s", cert_uid)
    nickname = get_nickname(cert_uid)
    if nickname:
        #logger.debug("&&& nickname %s", nickname) # c54356a1-9222-45b4-8d3f-91b8edaac1c4
        cert_obj_tuple = nss.find_certs_from_nickname(nickname)
        if len(cert_obj_tuple) > 1:
            raise ValueError("Представленный идентификатор %s соответсвует нескольким сертификатам" % cert_uid)
        elif len(cert_obj_tuple) == 0:
            raise ValueError("Пустая цепочка сертификатов")
        cert_obj = cert_obj_tuple[-1]
    else:
        raise ValueError("E: Empty nickname %s", nickname)
    cert_obj_chain = cert_obj.get_cert_chain()
    cert_der_chain = []
    for cert_obj in cert_obj_chain:
        cert_der_chain.append(cert_obj.der_data)
    return cert_der_chain

@nss_db_init
def get_cert_chain_pkcs7(cert: str, outform="DER") -> bytes:
    """Получить цепочку сертификатов PKCS#7 по заданному cert (id сертификата)
    в формате DER или DER->BASE64"""
    der_lst = get_cert_chain(cert)
    logger.info("&&& der_lst %s", der_lst)
    cert_obj_lst = []
    for der in der_lst:
        cert_obj_lst.append(mod_x509.get_cert_obj(der))
    logger.info("&&& cert_obj_lst %s", cert_obj_lst)
    der = mod_x509.cert_chain2pkcs7(cert_obj_lst, "DER")
    if outform == "DER":
        return der
    elif outform == "base64":
        return b64encode(der)

#def get_cert_chain_pkcs7(cert, outform="DER"):
#    """Получить цепочку сертификатов PKCS#7 по заданному id сертификата или по заданному объекту сертификата"""
#    #logger.debug(f"=== nsscerts.get_cert_chanin_pkcs7({type(cert)})") # <class 'str'>
#    pem_lst = get_cert_chain_pem(cert)
#    cmd = "openssl crl2pkcs7 -nocrl"
#    for i, pem in enumerate(pem_lst):
#        tmpfile = open(f"/dev/shm/cert{i}", "wb")
#        cmd += f" -certfile /dev/shm/cert{i}"
#        tmpfile.write(pem.encode())
#        tmpfile.close()
#    cmd += f" -outform {form} -out /dev/shm/chain.p7b"
#    #logger.debug("&&& cmd: %s", cmd) # &&& cmd: openssl crl2pkcs7 -nocrl -certfile /dev/shm/cert0 -certfile /dev/shm/cert1 -outform DER -out /dev/shm/chain.p7b
#    try:
#        res = os.system(cmd)
#    except Exception as e:
#        logger.error("Ошибка %s команды %s -> %s", e, cmd, res)
#        return None
#    tmpfile = open("/dev/shm/chain.p7b", "rb")
#    pkcs7 = tmpfile.read()
#    #os.system("rm /dev/shm/chain.p7b")
#    return pkcs7

# def certutil_from_dict(dct):
#     """Cборка команды из словаря.
#        Элементы словаря имеют вид:
#          {"cmd": ""} - запускаемая команда
#          {"opt": ""} - ключ/опция задана, но аргумент/значение у нее не предусмотрено;
#          {"opt": "value"} - ключ/опция задана и содержит аргумент/значение;
#          {"opt": None} - ключ/опция не задана
#     """
#     ret_lst = []
#     for key, arg in dct.items():
#         ret_lst.append(key)
#         if arg is not None:
#             if type(arg) is str and arg.find(" ") > 0:
#                 arg = "\"" + arg + "\""
#             ret_lst.append(str(arg))
#     return " ".join(ret_lst)
#
# def new_user_cert_der(csr_pem, serial, issuer_id, valid=12):
#     """Выпустить новый сертификат пользователя на основе запроса на выпуск сертификата"""
#     with open("/dev/shm/tmpcsr.der", "wb") as csr_der_file:
#         try:
#             csr_der = mod_x509.csr_pem2der(csr_pem)
#         except Exception as e:
#             logger.error("* csr_pem2der %s", e)
#             return False
#         csr_der_file.write(csr_der)
#     issuer_nickname = get_nickname(issuer_id)
#     logger.info("&&& issuer_nickname: %s", issuer_nickname)
#     logger.info("&&& serial:%s", serial)
#     logger.info("&&& valid: %s", valid)
#     # cmd = {
#     #     "certutil": "-C",
#     #     "-c": issuer_nickname,
#     #     "-i": "/dev/shm/tmpcsr.der",
#     #     "--keyUsage": "digitalSignature,nonRepudiation,keyEncipherment,critical",
#     #     "--extKeyUsage": "clientAuth,critical",
#     #     "-m": serial,
#     #     "-v": valid,
#     #     "-d": DB_PATH,
#     #     "-f": PWD_FILE
#     # }
#     cmd_lst = ['certutil', '-C',
#                '-c', issuer_nickname,
#                '-i', '/dev/shm/tmpcsr.der',
#                '--keyUsage', 'digitalSignature,nonRepudiation,keyEncipherment,critical',
#                '--extKeyUsage', 'clientAuth,critical',
#                '-m', str(serial),
#                '-v', str(valid),
#                '-d', DB_PATH,
#                '-f', PWD_FILE]
#     #cert_data = subprocess.check_output(cmd_lst)
#     proc = subprocess.Popen(cmd_lst, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
#     cert_data, err = proc.communicate()
#     logger.info("&&& error: %s", err)
#     logger.info("&&& cert_data: %s", [cert_data, proc.returncode])
#     return cert_data

def pem_normalize(pem: str) -> str:
    """Нормализовать получаемый от FreeIPA запрос на сертификт"""
    #if not pem.find("REQUEST-----\n"):
    #logger.info("&&& REQUEST-----: %s", "REQUEST") 
    new_pem = pem.replace("REQUEST-----", "REQUEST-----\n")
    #if not pem.find("\n-----END"):
    #logger.info("&&& ----END: %s", "END") 
    new_pem = new_pem.replace("-----END", "\n-----END")
    return new_pem

@nss_db_init
def new_user_cert_pem(csr_pem: str, serial: int, issuer_id: str, valid=12):
    """Выпустить новый сертификат пользователя на основе запроса на выпуск сертификата"""
    pem = pem_normalize(csr_pem)
    with open("/dev/shm/tmpcsr.pem", "wb") as csr_pem_file:
        csr_pem_file.write(pem.encode())
    issuer_nickname = get_nickname(issuer_id) or "caSigningCert cert-pki-ca"
    logger.info("&&& issuer_nickname: %s", issuer_nickname)
    logger.info("&&& serial:%s", serial) # 3
    logger.info("&&& valid: %s", valid) # 12
    cmd_lst = ['certutil', '-C',
               '-c', issuer_nickname,
               '-i', '/dev/shm/tmpcsr.pem',
               '--keyUsage', 'digitalSignature,nonRepudiation,keyEncipherment,critical',
               '--extKeyUsage', 'clientAuth,critical',
               '-m', str(serial),
               '-v', str(valid),
               '-d', DB_PATH,
               '-f', PWD_FILE,
               '-a']
    #cert_data = subprocess.check_output(cmd_lst)
    proc = subprocess.Popen(cmd_lst, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    cert_data, err = proc.communicate()
    logger.info("&&& error: %s", err) # b''
    logger.info("&&& cert_data: %s", [cert_data, proc.returncode]) # [b'-----BEGIN CERTIFICATE-----\\nMIIDGzCCAgOgAwIBAgIBAzANBgkqhkiG9w
    return (True, cert_data) if proc.returncode == 0 else (False, err)

@nss_db_init
def new_server_cert_pem(csr_pem, serial, issuer_id, valid=12):
    """
    Выпустить новый сетрификат службы (krb5-kdc, apache2, dirsrv)
    на основе полученного запроса на выпуск сертификата
    """
    san_ext_file = mod_x509.put_san_ext(csr_pem)
    logger.info("&&&> san_ext_file: %s", san_ext_file)
    with open("/dev/shm/tmpcsr.pem", "wb") as csr_pem_file:
        csr_pem_file.write(csr_pem)
    issuer_nickname = get_nickname(issuer_id)
    logger.info("&&&> issuer_nickname: %s", issuer_nickname)
    logger.info("&&&> serial:%s", serial) # 3
    logger.info("&&&> valid: %s", valid) # 12
    cmd_lst = ['certutil', '-C',
               '-c', issuer_nickname,
               '-i', '/dev/shm/tmpcsr.pem',
               '--keyUsage', 'digitalSignature,nonRepudiation,keyEncipherment,dataEncipherment,critical',
               '--extKeyUsage', 'clientAuth,serverAuth,critical',
               '-m', str(serial),
               '-v', str(valid),
               '-d', DB_PATH,
               '-f', PWD_FILE,
               '-a']
    if san_ext_file:
        logger.info("new_server_cert_pem(): insert SAN from CSR")
        cmd_lst += ["--extGeneric", "2.5.29.17:not-critical:" + san_ext_file]
    proc = subprocess.Popen(cmd_lst, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    cert_data, err = proc.communicate()
    logger.info("&&& error: %s", err) # b''
    logger.info("&&& cert_data: %s", [cert_data, proc.returncode]) # [b'-----BEGIN CERTIFICATE-----\\nMIIDGzCCAgOgAwIBAgIBAzANBgkqhkiG9w
    return cert_data

@nss_db_init
def new_ca_cert(nickname, subject, serial, issuer_nickname, valid=24):
    """
    Выпустить новый сетрификат ЦС
    """
    logger.info("&&&> nickname:%s subject:%s", nickname, subject)
    logger.info("&&&> serial:%s", serial) # 3
    logger.info("&&&> issuer_nickname: %s", issuer_nickname) # 24
    cmd_lst = ['certutil', '-S',
               '-z', NOISE_FILE,
               '-n', nickname,
               '-c', issuer_nickname,
               '-s', subject,
               '--keyUsage', 'digitalSignature,nonRepudiation,certSigning,crlSigning,critical',
               '-m', str(serial),
               '-v', str(valid),
               '-d', DB_PATH,
               '-f', PWD_FILE,
               '-g', '2048',
               '-2',
               '-Z', 'SHA256', '-t' 'u,u,u']
    with subprocess.Popen(cmd_lst, stdin=subprocess.PIPE,stdout=subprocess.PIPE, stderr=subprocess.STDOUT) as proc:
        out, err = proc.communicate('y\n1\ny\n'.encode())
    logger.info("&&&> error: %s", err) # b''
    logger.info("&&&> out: %s", [out, proc.returncode])
    return (True,out) if proc.returncode == 0 else (False,err)

def delete_cert(cert_id):
    """Удалить заданный сертификат"""
    nickname = get_nickname(cert_id)
    logger.info("&&&< nickname: %s", nickname)
    cmd_lst = ['certutil', '-D', '-n', nickname, '-d', DB_PATH]
    proc = subprocess.Popen(cmd_lst, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    out, err = proc.communicate()
    logger.info("&&&< error: %s", err)
    logger.info("&&&< out: %s", [out, proc.returncode])
    return (True,out) if proc.returncode == 0 else (False,err)

#def get_cert_fingerprint(cert_obj):
#    """ Получить значения для поля certFingerprint из объекта сертификата """
#    str_lst = cert_obj.signed_data.format().split()
#    out = ""
#    fingerprint = False
#    for word in str_lst:
#        if  word == 'Fingerprint':
#            fingerprint = True
#        else:
#            if fingerprint:
#                if "(" in word and ")" in word:
#                    word = word[1:-2] + ":" # (SHA256): -> SHA256
#                else:
#                    word = "        " + word
#                out += word + "\n"
#    return out

#@nss_db_init
#def get_cert_xml(serial_number):
#    """ipa cert-show"""
#    logger.debug("=== get_certs_xml === %s", serial_number)
#    cert_obj = get_cert_obj(serial_number)
#    data = {}
#    data['certFingerprint'] = get_cert_fingerprint(cert_obj)
#    data['noCertImport'] = "true" # TODO: Что это?
#    data['emailCert'] = "true"    # TODO: Что это?
#    data['serialNumber'] = serial_number
#    data['authorityid'] = "ca"
#    data['reqId'] = serial_number
#    data['pkcs7ChainBase64'] = b64encode(get_cert_chain_pkcs7(cert_obj)).decode()
#    data['certPrettyPrint'] = "Certificate: \n        " + cert_obj.format()
#    data['certChainBase64'] = b64encode(cert_obj.der_data).decode()
#    data['revocationReason'] = 0
#    outdict = {"xml": { "header": data}}
#    logger.debug("--- get_cert_xml(): outdict: %s", outdict)
#    xml = xmltodict.unparse(outdict)
#    logger.debug("--- get_cert_xml(): xml: %s", xml)
#    return xml

@nss_db_init
def get_cert_der(cert_id):
    """Получить сертификат в кодировке DER"""
    nickname = get_nickname(cert_id)
    if nickname:
        cert_obj = nss.find_certs_from_nickname(nickname)
        return cert_obj[-1].der_data
    return None

@nss_db_init
def get_cert_subject_serial(nickname) -> (str, int):
    """Получить значение subject сертификата"""
    cert_obj = nss.find_certs_from_nickname(nickname)
    logger.debug("&&& subject: %s", cert_obj[-1].subject)
    return (str(cert_obj[-1].subject), cert_obj[-1].serial_number)

if __name__ == "__main__":
    # Пример использования:
    #der = get_cert_der("87bffe9d-8fbb-41b4-be44-57a5df85575b")
    #print(der)
    pass
