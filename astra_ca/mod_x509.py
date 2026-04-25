#!/usr/bin/python3

"""Библиотека функций обработки сертификатов c использованием библиотеки SSL"""

import os
import logging
import base64
from cryptography import x509
from cryptography.hazmat.backends import default_backend
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
from cryptography.hazmat.primitives.serialization import pkcs7

logger = logging.getLogger(os.path.basename(__file__))

def cert_der2pem(der):
    """Конвертировать сертификат из формата DER в PEM"""
    cert_x509 = x509.load_der_x509_certificate(der, backend=default_backend())
    return cert_x509.public_bytes(Encoding.PEM)

def cert_chain2pkcs7(cert_obj_chain, outform="PEM"):
    """Закодировать цепочку сертификатов в формат PKCS#7 (PEM и DER)"""
    for cert in cert_obj_chain:
        #logger.info("=== cert_obj_chain: %s", cert_obj_chain)
        logger.info("=== cert_subject: %s", cert.subject.rfc4514_string())
    if outform == "PEM":
        result = pkcs7.serialize_certificates(cert_obj_chain, Encoding.PEM) # b'-----BEGIN PKCS7-----\nMIIGlAYJK ...
    elif outform == "DER":
        result = pkcs7.serialize_certificates(cert_obj_chain, Encoding.DER)
    elif outform == "base64":
        result = base64.b64encode(pkcs7.serialize_certificates(cert_obj_chain, Encoding.DER))
    else:
        raise ValueError("Аргумент outform должен иметь значение 'PEM' или 'DER' или 'base64'")
    return result

def get_csr_obj(pem):
    """ Получить объект запроса на выпуск сертификата"""
    if type(pem) is str:
        pem = pem.encode()
    return x509.load_pem_x509_csr(pem, backend=default_backend())

# def csr_pem2der(pem):
#     """Конвертировать запрос на выпуск сертификата из формата PEM в DER"""
#     #if type(pem) is str:
#     #    pem = pem.encode()
#     #csr_obj = x509.load_pem_x509_csr(pem, backend=default_backend())
#     logger.info("> csr_pem2der: pem %s type %s", pem, type(pem))
#     csr_obj = get_csr_obj(pem)
#     logger.info("> csr_pem2der: csr_obj type %s", type(csr_obj))
#     logger.info("> csr_pem2der: csr_obj.public_bytes %s", csr_obj.public_bytes)
#     logger.info("> csr_pem2der: Encoding.DER %s", Encoding.DER)
#     return csr_obj.public_bytes(Encoding('DER'))


def get_cert_key_len(der: bytes):
    """Получить длинну публичного ключа сертификата"""
    cert_x509 = x509.load_der_x509_certificate(der, backend=default_backend())
    pub_key = cert_x509.public_key()
    return pub_key.key_size

def get_cert_pub_key_der(cert_obj) -> bytes:
    """Получить открытый ключ сертификата"""
    logger.info("=== subject %s", cert_obj.subject.rfc4514_string())
    pk = cert_obj.public_key()
    logger.info("=== pk %s size %s", pk, pk.key_size, )
    logger.info("=== Encoding %s type %s", Encoding['DER'], type(Encoding['DER']))
    logger.info("=== PublicFormat %s type %s", PublicFormat['PKCS1'], type(PublicFormat['PKCS1']))
    try:
        result = pk.public_bytes(Encoding('DER'), PublicFormat['PKCS1'])
    except (ValueError, TypeError) as e:
        result = b"FF"
        logger.error("* get_cert_pub_key_der: %s", e)
    return result

def get_cert_obj(der: bytes, inform="DER"):
    """Возвращает объект класса cryptography.x509.Certificate"""
    if type(der) is str:
        der = der.encode()
    if inform == "PEM":
        return x509.load_pem_x509_certificate(der, backend=default_backend())
    return x509.load_der_x509_certificate(der, backend=default_backend())

def get_cert_ext(cert_obj, ext_name):
    """Получить расширение сертификата в виде объекта.
           Некоторые страндартные имена расширений сертификатов и возвращаемый тип их объекта:
       keyUsage                       <class 'cryptography.x509.extensions.KeyUsage'>
       basicConstraints               <class 'cryptography.x509.extensions.BasicConstraints'>
       authorityInfoAccess            <class 'cryptography.x509.extensions.AuthorityInformationAccess'>
       certificatePolicies            <class 'cryptography.x509.extensions.CertificatePolicies'>
       cRLDistributionPoints          <class 'cryptography.x509.extensions.CRLDistributionPoints'>
       subjectAltName                 <class 'cryptography.x509.extensions.SubjectAlternativeName'>
       extendedKeyUsage               <class 'cryptography.x509.extensions.ExtendedKeyUsage'>
       authorityKeyIdentifier         <class 'cryptography.x509.extensions.AuthorityKeyIdentifier'>
       subjectKeyIdentifier           <class 'cryptography.x509.extensions.SubjectKeyIdentifier'>
       signedCertificateTimestampList <class 'cryptography.x509.extensions.PrecertificateSignedCertificateTimestamps'>
    """
    for ext in cert_obj.extensions:
        if ext_name == ext.oid._name:
            return ext.value
    return None

def get_public_bytes_b64(pem) -> bytes:
    """Возвращает сертификат без заголовков"""
    #logger.debug("-64- pem %s type %s", pem, type(pem)) # <class 'str'>
    if type(pem) is str:
        public_bytes_lst = pem.split('\n')[1:-2]
    else:
        public_bytes_lst = pem.decode().split('\n')[1:-2]
    tmp = "".join(public_bytes_lst)
    public_bytes_lst = tmp.split('\r')
    return "".join(public_bytes_lst).encode()

# def get_public_bytes_b64(obj):
#     """Возвращает содержательную часть сертификата/запроса сертификата"""
#     try:
#         result = base64.b64encode(obj.public_bytes(Encoding['DER'], PublicFormat['PKCS1']))
#     except (TypeError, ValueError) as e:
#         result = b"0F"
#         logger.error("* get_public_bytes_b64: %s -> %s", e)
#     return result

def get_subject_public_bytes_b64(obj):
    """Возвращает subject, закодированный в b64"""
    return base64.b64encode(obj.subject.public_bytes(Encoding['DER']))

def split_hex(hex_str: str) -> str:
    """16-ричное число разбивает по 2 знака разделенных двоеточием, по 16 пар в строке"""
    if hex_str.startswith('0x') or hex_str.startswith('0X'):
        hex_str = hex_str[2:]
    split_str = ""
    for i in range(0, len(hex_str), 2):
        split_str += hex_str[i:i+2]+":"
        if (i+2) % 32 == 0:
            split_str += "\n"
    return split_str

def get_cert_fingerprint(cert, alg="SHA256", outform="DER"):
    """Возвращает значение контрольной суммы (хеша) сертификата"""
    if alg == "SHA256":
        result = cert.fingerprint(hashes.SHA256()) #b'\xa2*\x0cgR\xb8\x1b\xe5a\xae\xba\xf4\xaaQ^\x05\x0b\x06lbn\xa8\x9c\x9a\xe8\x16\x1b\xc4s`\x8dx'
    elif alg == "MD5":
        result = cert.fingerprint(hashes.MD5()) # b'\xb2\x01\x93\xf9t\xee$\xec\x86\xbf\xaam[Q\x14+'
    elif alg == "SHA1":
        result = cert.fingerprint(hashes.SHA1()) # # b'\xff\xce\xb8\x12\x8fe\xc4\xb4k\x05o*\xc7u\x88<\xf9A\xb1\x0c'
    elif alg == "SHA512":
        result = cert.fingerprint(hashes.SHA512()) # b'\x18w\xc7Xd\xd6d\x05\xc4\xad?\xed\x85\x88\x13>* ...'
    else:
        raise ValueError(alg)
    if outform == "hex":
        result = split_hex(result.hex().upper()) # 'B2:01:93:F9:74:EE:24:EC:86:BF:...
    return result


def cert_extensions_pretty_print(obj, indent=""):
    """Возвращает состав расширений в человеко-читаемом виде"""
    exts_str = ""
    try:
        for ext in obj.extensions:
            exts_str += indent + "Identifier: " + ext.oid._name + " - " + ext.oid.dotted_string + "\n"
            exts_str += indent + "    Critical: "
            exts_str += "yes\n" if ext.critical else "no\n"
            exts_str += indent + "    " + ext.value.oid._name + "\n"
            try:
                for val in ext.value:
                    exts_str += indent + "        " + val._name or val.dotted_string
                    exts_str += "\n"
            except Exception:
                pass
    except ValueError as e:
        exts_str = str(e)
    return exts_str

def cert_pretty_print(obj) -> str:
    #TODO: замена pretty_print
    """Содержание сертификата в человеко-читаемом виде"""
    serial_hex = hex(obj.serial_number)
    sign_alg = obj.signature_algorithm_oid._name + " - " + obj.signature_algorithm_oid.dotted_string
    issuer = obj.issuer.rfc4514_string()
    before = obj.not_valid_before_utc.strftime("%Y-%m-%d %H:%M:%S")
    after = obj.not_valid_after_utc.strftime("%Y-%m-%d %H:%M:%S")
    subject = obj.subject.rfc4514_string()
    exp = obj.public_key().public_numbers().e
    size = obj.public_key().key_size
    modulus = split_hex(hex(obj.public_key().public_numbers().n).upper())
    extensions = cert_extensions_pretty_print(obj, 12 * " ")
    signature = split_hex(obj.signature.hex().upper())
    md5 = get_cert_fingerprint(obj, alg="MD5", outform="hex")
    sha1 = get_cert_fingerprint(obj, alg="SHA1", outform="hex")
    sha256 = get_cert_fingerprint(obj, alg="SHA256", outform="hex")
    sha512 = get_cert_fingerprint(obj, alg="SHA512", outform="hex")
    res_str = """Certificate:
    Data:
        Version:  v3
        Serial Number: %s
        Signature Algorithm: %s
        Issuer: %s
        Validity:
            Not Before: %s
            Not  After: %s
        Subject: %s
        Subject Public Key Info:
            Algorithm: RSA - 1.2.840.113549.1.1.1
            Public Key:
                Exponent: %d
                Public Key Modulus: (%d bits) :
%s
        Extensions:
%s
        Signature:
            Algorithm: %s
            Signature:
%s
        FingerPrint:
            MD5:
%s
            SHA1:
%s
            SHA256:
%s
            SHA512:
%s
""" % (serial_hex, sign_alg, issuer, before, after, subject, exp, size, modulus, extensions, sign_alg, signature, md5, sha1, sha256, sha512)
    return res_str

def get_cert_pem(cert_obj) -> bytes:
    """Возвращает сертификат в формате PEM"""
    return cert_obj.public_bytes(Encoding('PEM'))

def pretty_print(cert) -> str: # TODO: заменить на cert_pretty_print. сначала профилировать
    """Возвращает сертификат в виде человекочитаемого текста"""
    if type(cert) is bytes:
        cert_pem = cert
    else:
        cert_pem = get_cert_pem(cert)
    logger.info("=== cert_pem %s type %s", cert_pem, type(cert_pem)) # type <class 'bytes'>
    tmpfile = open("/dev/shm/tmpcert.pem", "wb")
    tmpfile.write(cert_pem)
    tmpfile.close()
    tmpfile.flush()
    cmd = "openssl x509 -in /dev/shm/tmpcert.pem -noout -text"
    try:
        out = os.popen(cmd)
        res = out.read()
        if not res:
            raise ValueError("Пустой файл /dev/shm/tmpcert.pem")
    except Exception as err:
        logger.error("* pretty_print %s cmd: %s -> %s", err, cmd, res)
        return None
    return out.read()

def get_subject_lst(subject_obj):
    """Возвращает список компонентов поля subject в виде словаря
      {'countryName': 'RU', 'commonName': 'ipauser02', 'emailAddress': 'ipauser02@testdomain.test'}"""
    ret_lst = {}
    for i in subject_obj:
        ret_lst[i.oid._name] = i.value
    return ret_lst

def get_email_from_subject(cert_obj):
    """Возвращает значение электронной почты пользователя"""
    for key, value in get_subject_lst(cert_obj.subject).items():
        if key == 'emailAddress':
            return value
    return None

def get_email_from_ext(cert_obj):
    """Получить адрес ЭП из расширения SubjectAlternativeName сертификата"""
    for ext in cert_obj.extensions:
        if type(ext.value) is x509.extensions.SubjectAlternativeName:
            for value in ext.value.get_values_for_type(x509.GeneralName):
                if '@' in value:
                    return value
    return None

def put_san_ext(csr_pem):
    """Получить расширение SAN из запроса на сертификат и положить его в файл"""
    result = None
    csr_obj = get_csr_obj(csr_pem)
    logger.info("=== type csr_pem %s csr_obj: %s", type(csr_pem), csr_obj)
    logger.info("\==csr_obj.extensions: %s", csr_obj.extensions)
    for ext in csr_obj.extensions:
        logger.info(" \== type: %s, ext: %s", type(ext), ext)
        if type(ext.value) is x509.extensions.SubjectAlternativeName:
            pb = ext.value.public_bytes()
            with open("/dev/shm/san_csr.ext", "wb") as f:
                f.write(pb)
                result = f.name
            break
        else:
            logger.info(" \== not SAN ext")
    return result
