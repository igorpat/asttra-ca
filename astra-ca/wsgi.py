# Authors:certs_xml = mod_nss.
#get_certs_xml(environ.get('SERVER_NAME','localhost'))
#   Rob Crittenden <rcritten@redhat.com>
#   Jason Gerard DeRose <jderose@redhat.com>
#   John Dennis <jdennis@redhat.com>
#
# Copyright (C) 2010  Red Hat
# see file 'COPYING' for use and warranty information
#
# This program is free software; you can redistribute it and/or modify
# it under the terms of the GNU General Public License as published by
# the Free Software Foundation, either version 3 of the License, or
# (at your option) any later version.
#
# This program is distributed in the hope that it will be useful,
# but WITHOUT ANY WARRANTY; without even the implied warranty of
# MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
# GNU General Public License for more details.
#
# You should have received a copy of the GNU General Public License
# along with this program.  If not, see <http://www.gnu.org/licenses/>.
#

"""
WSGI appliction for astra-ca server.
"""


import logging
import os
import re
import json
import time
import uuid
from base64 import b64encode
from urllib.parse import unquote
import xmltodict

import astra_ca.mod_nss as mod_nss
import astra_ca.mod_ldap as mod_ldap
import astra_ca.mod_x509 as mod_x509


logging.basicConfig(level=logging.DEBUG)
logger = logging.getLogger(os.path.basename(__file__))


logger.info('*** PROCESS START ***')

def parse_request_body(request_body: bytes, decode=False) -> dict:
    """Преобразовать тело POST запроса в словарь.
       Применяется, когда request_body имеет вид b'requestId=2&xml=true&op=approve&signingAlg=SHA256withRSA'
    """
    result = {}
    for item in request_body.split(b"&"):
        logger.debug("+-+ item: %s", item)
        key, value = item.split(b"=", maxsplit=1)
        result[key.decode()] = value.decode() if decode else value
    return result

def application(environ, start_response):
    """Исполняемая WSGI функция"""
    logger.info("+++++ REQUEST_URI" + environ.get('REQUEST_URI', ' в environ Нет REQUEST_URI'))
    logger.info("++++ ENVIRON: %s", environ)
    if environ.get('REQUEST_METHOD') == "POST":
        wsgi_input = environ.get('wsgi.input', '')
        request_body = wsgi_input.read()
        logger.info("++++ request body: %s", request_body)
    elif environ.get('REQUEST_METHOD') in ["GET", "DELETE"]:
        query_dct = {}
        if environ['QUERY_STRING']:
            for item in environ['QUERY_STRING'].split('&'):
                key, value = item.split('=')
                query_dct[key] = value

    # Логин-разлогин
    if environ['PATH_INFO'] == "/rest/account/login":
        start_response('200 OK', [('Content-Type', 'text/xml'),
                                  ('Set-Cookie', 'ipa_session=MagBearerToken=b%2f04VLsALIGx19LnsBCr%2f8D2YVyvoK5gYRZo7uroa3pwWU0eITJK7VxR9qk%2bNsAkHwd0p2j78Flov%2f7uYHTF6hgrRYOmFUvtuQr5uV9lhUBMCw7SDky0U0AhT0UVdGDSpeK%2br8vAe7sVe8x5SLVWaJ9DKL30UmXgYV5PDq5Hxrn8OF4%2bpVSAXC9wnSSmyf9nIHU%2fxfZ%2bUUZKlD2CbG9%2ftw%3d%3d;path=/ipa;httponly;secure;')
                                 ])
        #json#b'{"id":"ipara","FullName":"ipara","Roles":["Certificate Manager Agents","Registration Manager Agents","Security Domain Administrators"],"Attributes":{"Attribute":[]}}'
        return [b"""<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<Account id="admin"><Attributes/><Email>root@localhost</Email>
<FullName>admin</FullName>
<Roles><Role>Administrators</Role>
<Role>Certificate Manager Agents</Role>
<Role>Enterprise CA Administrators</Role>
<Role>Enterprise KRA Administrators</Role>
<Role>Enterprise OCSP Administrators</Role>
<Role>Enterprise RA Administrators</Role>
<Role>Enterprise TKS Administrators</Role>
<Role>Enterprise TPS Administrators</Role>
<Role>Security Domain Administrators</Role></Roles></Account>"""]

    elif environ['PATH_INFO'] == "/rest/account/logout":
        start_response('200 OK', [('Content-Type', 'text/xml')])
        return [b'']
    elif environ.get('REQUEST_URI', '') == "/ca/ee/ca/getCertChain": # Запрос из ipa-ca-install
        #curl -k http://ipasrv.testdomain.test:8080/ca/ee/ca/getCertChain -i
        cert_id = "caSigningCert cert-pki-ca"
        chain = mod_nss.get_cert_chain_pkcs7(cert_id, outform="base64") # bytes
        response = {"Response" : {"Status": "0", "ChainBase64" : chain.decode()}} # dict
        logger.debug("--- getCertChain response %s", response) # {'Response': {'Status': '0', 'ChainBase64': 'MIIExgYJK...
        start_response('200 OK', [('Content-Type', 'application/json')])
        return [json.dumps(response).encode()]
    # ----------------------------------------
    # Центры сертификации /ca/rest/authorities
    # ----------------------------------------
    # ca-show ca-del # Get Certificate Authority Certificate
    elif re.match(r'/rest/authorities/.*/cert', environ['PATH_INFO']): # '/rest/authorities/92a....ec1d/cert'
        ca_id = environ['PATH_INFO'].split("/")[-2]
        logger.debug("+++ ca_id: %s", ca_id)
        cert_id = mod_ldap.get_auth_nick(ca_id)
        der = mod_nss.get_cert_der(cert_id)
        #logger.debug("+++ show der: %s", der)
        start_response('200 OK', [('Content-Type', 'application/pkix-cert')])
        return [der]
    # ca-show # Get Certificate Authority Certificate Chain
    elif re.match(r'/ca/rest/authorities/.*/chain', environ.get('REQUEST_URI', '')): # /ca/rest/authorities/bf2bf802-43c...b47b2023/chain
        auth_id = environ['REQUEST_URI'].split("/")[-2] # c54356a1-9222-45b4-8d3f-91b8edaac1c4
        logger.debug("+++ auth_id %s", auth_id)
        auth_cert_nick = mod_ldap.get_auth_nick(auth_id)
        pkcs7 = mod_nss.get_cert_chain_pkcs7(auth_cert_nick)
        logger.debug("+++ pkcs7: %s", pkcs7)
        if type(pkcs7) is bytes:
            start_response('200 OK', [('Content-Type', 'application/pkcs7-mime')])
            return [pkcs7]
    elif environ['PATH_INFO'] == '/rest/authorities/host-authority': # [28/31]: adding 'ipa' CA entry
        subject, serial = mod_nss.get_cert_subject_serial("caSigningCert cert-pki-ca")
        authority_key_host = environ['SERVER_NAME'] + ":" + environ['SERVER_PORT']
        logger.info("+++ subject: %s serial: %s", subject, serial) #CN=Certificate Authority,O=TESTDOMAIN.TEST serial: 1
        authority_uuid = mod_ldap.insert_host_authority(subject, serial, "Host authority")
        logger.info("+++ auth_uuid: %s", authority_uuid) #  92a9e1d5-959b-3a83-9178-6a267cafec1d
        response = {"isHostAuthority": True, "id": authority_uuid, "issuerDN": subject, "serial": serial, "dn": subject,
                    "enabled": True, "description": "Host authority", "ready": True}
        logger.info("+++ response: %s", response) # {'isHostAuthority': True, 'id': '92a9e1d5-959b-3a83
        start_response('200 OK', [('Content-Type', 'application/json')])
        return [json.dumps(response).encode()]
    elif environ['PATH_INFO'] == "/rest/authorities":
        request_method = environ.get('REQUEST_METHOD')
        logger.info("+++ request_method %s", request_method) # POST/GET
        # ca-add (POST)
        if request_method == "POST": # Create Certificate Authority
            # TODO https://github.com/dogtagpki/pki/wiki/CA-Create-Authority-REST-API
            request_dct = json.loads(request_body.decode()) # {"parentID": "host-authority", "dn": "cn=test2"}
            logger.debug("+++ request_dct: %s", request_dct)
            authority_key_host = environ['SERVER_NAME'] + ":" + environ['SERVER_PORT']
            serial = mod_ldap.get_next_serial()
            logger.debug("+++ serial: %s", serial)
            authority_uuid = str(uuid.uuid3(uuid.NAMESPACE_X500, request_dct['dn']))
            logger.debug("+++ authority_uuid: %s", authority_uuid)
            nickname = 'caSigningCert cert-pki-ca %s' % authority_uuid
            result, out = mod_nss.new_ca_cert(nickname, request_dct['dn'], serial, "caSigningCert cert-pki-ca", valid=24)
            logger.debug("+++ result: %s out: %s", result, out)
            if result:
                mod_ldap.insert_authority(nickname, authority_uuid, request_dct['dn'], request_dct['parentID'], serial, authority_key_host)
                cert_der = mod_nss.get_cert_der(nickname)
                logger.debug("+++ cert_der: %s", cert_der)
                mod_ldap.insert_ca_cert(cert_der, request_dct['dn'], serial, valid=24, profile_id="caCACert")
                start_response('200 OK', [('Content-Type', 'application/json')])
                resp_dct = {'id': authority_uuid, 'serial': authority_uuid,
                            'dn': request_dct['dn'], 'issuerDN': 'CN=Certificate Authority,O=TESTDOMAIN.TEST'}
                return [json.dumps(resp_dct).encode()]
            else:
                start_response('500 X', [('Content-Type', 'application/json')])
                return [json.dumps(out.decode()).encode()]
        # List Certificate Authorities
        elif request_method == "GET": # Вариант пока не проверялся, написан вслепую (похоже FreeIPA его не использует)
            ca_lst = mod_ldap.get_ca_lst()
            logger.debug("+++ ca_lst: %s", ca_lst)
            if ca_lst:
                start_response('200 OK', [('Content-Type', 'application/json')])
                logger.info("+++ ca_lst: %s", json.dumps(ca_lst).encode())
                return [json.dumps(ca_lst).encode()]
    # ipa ca-enable
    elif re.match(r'/rest/authorities/.*/enable', environ['PATH_INFO']):
        logger.info("TODO: https://github.com/dogtagpki/pki/wiki/CA-Enable-Authority-REST-API")
        result = mod_ldap.enable_disable_ca(environ['PATH_INFO'].split("/")[-2], "enable")
        if result:
            start_response('200 OK', [('Content-Type', 'application/json')])
            return [json.dumps(result).encode()]
    #ipa ca-disable
    elif re.match(r'/rest/authorities/.*/disable', environ['PATH_INFO']):
        logger.info("TODO: https://github.com/dogtagpki/pki/wiki/CA-Disable-Authority-REST-API")
        result = mod_ldap.enable_disable_ca(environ['PATH_INFO'].split("/")[-2], "disable")
        if result:
            start_response('200 OK', [('Content-Type', 'application/json')])
            return [json.dumps(result).encode()]
    # ca-del
    elif re.match(r'/rest/authorities/.*', environ['PATH_INFO']): # '/rest/authorities/92a....ec1d' # 'REQUEST_METHOD': GET
        auth_id = environ['PATH_INFO'].split("/")[-1]
        if environ['REQUEST_METHOD'] == 'GET': # Get Certificate Authority
            logger.debug("+++ query_dct: %s", query_dct)
            auth_dct = mod_ldap.get_auth_data(auth_id) 
            logger.debug("+++ auth_dct del: %s", auth_dct)
#{'authorityDN': [b'cn=test6'], 'authorityEnabled': [b'TRUE'], 'authorityID': [b'38dc0d77-af0b-3239-b8a7-7d8046a98269'],
# 'authorityKeyNickname': [b'caSigningCert cert-pki-ca 38dc0d77-af0b-3239-b8a7-7d8046a98269'], 
#'cn': [b'38dc0d77-af0b-3239-b8a7-7d8046a98269'], 'objectClass': [b'authority', b'top'], 
#'authorityParentDN': [b'CN=Certificate Authority,O=TESTDOMAIN.TEST'], 'authorityParentID': [b'92a9e1d5-959b-3a83-9178-6a267cafec1d'], 
#'authoritySerial': [b'1000'], 'authorityKeyHost': [b'ipasrv.testdomain.test:443']}
            
            #if result:
            resp_dct = dict(isHostAuthority=True if auth_dct['authorityDN'][-1] == b"CN=Certificate Authority,O=TESTDOMAIN.TEST" else False,
                            id=auth_dct.get('authorityParentID')[-1].decode(),
                            parentID=auth_dct.get('authorityID')[-1].decode(), 
                            issuerDN=auth_dct.get('authorityParentDN')[-1].decode(),
                            serial=auth_dct.get('authoritySerial')[-1].decode(),
                            dn=auth_dct.get('authorityDN')[-1].decode(), 
                            enabled=False,
                            ready=True)
            # enabled True if auth_dct['authorityEnabled'][-1].decode() == 'TRUE' else False,
            start_response('200 OK', [('Content-Type', 'application/json')])
            return [json.dumps(resp_dct).encode()]
        elif environ['REQUEST_METHOD'] == 'DELETE': # Delete Certificate Authority
            result = mod_nss.delete_cert(auth_id)
            mod_ldap.del_auth(auth_id)
            start_response('200 OK', [('Content-Type', 'application/json')])
            return [json.dumps({}).encode()]
    # -----------
    # Сертификаты
    # -----------
    # ipa cert-find
    elif environ['PATH_INFO'] == "/rest/certs/search": # /ca/rest/certs/search?size=2147483647
        if environ['HTTP_ACCEPT'] == "application/json": # 1.8
            req_ordered_dict = json.loads(request_body.decode())
            cert_lst = {}
            if req_ordered_dict['subjectInUse'] == 'true':
                cert_lst = mod_ldap.get_certs(subject_name=req_ordered_dict['commonName'])
            else:
                cert_lst = mod_ldap.get_certs()
            #if len(cert_lst) > 0:
            start_response('200 OK', [('Content-Type', 'application/json;charset=UTF-8')])

            return [json.dumps(cert_lst).encode()]
        elif 'xml' in environ['HTTP_ACCEPT']: # 1.7
            req_ordered_dict = xmltodict.parse(request_body.decode())
            if req_ordered_dict['CertSearchRequest']['subjectInUse'] == "true":
                cert_lst = mod_ldap.get_certs(subject_name=req_ordered_dict['CertSearchRequest']['commonName'])
            else:
                cert_lst = mod_ldap.get_certs()
            certs_xml = xmltodict.unparse(cert_lst, short_empty_elements=True)
            if len(cert_lst) > 0:
                start_response('200 OK', [('Content-Type', 'application/xml;charset=UTF-8')])
                return [certs_xml.encode()]

    # ipa cert-show <serial> # 'REQUEST_METHOD': 'GET' 'HTTP_ACCEPT': 'application/json' 'REQUEST_SCHEME': 'https'
    # ipa cert-revoke <serial>
    elif re.match(r'/rest/certs/*', environ['PATH_INFO']):
        serial = environ['PATH_INFO'].split("/")[-1]
        if serial.startswith('0x'):
            serial = str(int(serial, 16))
        cert_dict = mod_ldap.get_cert_data(serial, environ['CONTEXT_PREFIX'] + "://" + environ['HTTP_HOST'] + environ['REQUEST_URI'])
        logger.info("+++ cert_dict %s", cert_dict)
        start_response('200 OK', [('Content-Type', 'application/json;charset=UTF-8')])
        return [json.dumps(cert_dict).encode()]
    elif "/ca/displayBySerial" in environ['REQUEST_URI']:
        start_response('200 OK', [('Content-Type', 'application/xml;charset=UTF-8')])
        #wsgi_input = environ.get('wsgi.input','')
        #request_body = wsgi_input.read()
        logger.info("+++ displayBySerial request body: %s", request_body) # b'serialNumber=1&xml=true'
        for item in request_body.decode().split("&"):
            if 'serialNumber' in item:
                serial_number = item.split("=")[1]
                break
        cert_dict = mod_ldap.get_cert_xml(serial_number)
        xml = xmltodict.unparse(cert_dict)
        logger.debug("+++ get_cert_xml(): %s", xml)
        return [xml.encode()]
    # ipa cert-revoke <serial> # 'REQUEST_METHOD': 'POST' 'QUERY_STRING': '' 'HTTP_ACCEPT': 'application/json'
    elif re.match('/rest/agent/certs/.*/revoke', environ['PATH_INFO']):
        serial = environ['PATH_INFO'].split("/")[-2]
        reason = json.loads(request_body.decode())['reason'] # request body: b'{"reason":"Certificate_Hold"}'
        result, descr, http_status = mod_ldap.revoke_cert(serial, reason)
        req_id = mod_ldap.insert_revoke_request("revocation", reason, descr)
        ##if result: # TODO: определить requestID по serial и в response вставить правилльно значение requestID и requestId
        response = {"requestID": hex(req_id),
                    "requestType": "revocation",
                    "requestStatus": "complete",
                    "requestURL": environ['REQUEST_SCHEME'] +"://" + environ['SERVER_NAME'] + ":" + environ['SERVER_PORT'] + environ['SCRIPT_NAME']+"/rest/certrequests/%s" % req_id,
                    "certId": hex(int(serial)),
                    "certURL": environ['REQUEST_SCHEME'] +"://" + environ['SERVER_NAME'] + ":" + environ['SERVER_PORT'] + environ['SCRIPT_NAME']+"/rest/certs/" + serial,
                    "operationResult": "success",
                    "requestId": hex(req_id)}
        if not result:
            response.update({"operationResult": "error", 
                             "errorMessage": descr + ", " + http_status})
        start_response('200 OK', [('Content-Type', 'application/json;charset=UTF-8')])
        return [json.dumps(response).encode()]
    elif re.match('/rest/agent/certs/.*/unrevoke', environ['PATH_INFO']):
        serial = environ['PATH_INFO'].split("/")[-2]
        #req_id = mod_ldap.get_request_by_serial(serial)
        result, descr, http_status = mod_ldap.unrevoke_cert(serial)
        req_id = mod_ldap.insert_revoke_request("unrevocation", msg=descr)
        response = {"requestID": hex(req_id),
                    "requestType": "unrevocation",
                    "requestStatus": "complete",
                    "requestURL": environ['REQUEST_SCHEME'] +"://" + environ['SERVER_NAME'] + ":" + environ['SERVER_PORT'] + environ['SCRIPT_NAME']+"/rest/certrequests/" + serial,
                    "certId": hex(int(serial)),
                    "certURL": environ['REQUEST_SCHEME'] +"://" + environ['SERVER_NAME'] + ":" + environ['SERVER_PORT'] + environ['SCRIPT_NAME']+"/rest/certs/%d" % req_id,
                    "operationResult": "success",
                    "requestId": hex(req_id)}
        if not result:
            response.update({"operationResult": "error", 
                             "errorMessage": descr + ", " + http_status})
        start_response('200 OK', [('Content-Type', 'application/json;charset=UTF-8')])
        return [json.dumps(response).encode()]

    elif '/ca/agent/ca/doRevoke' in environ['REQUEST_URI']: # 1.7
        start_response('200 OK', [('Content-Type', 'application/xml;charset=UTF-8')])
        request = unquote(request_body.decode()) # op=revoke&revocationReason=6&revokeAll=(certRecordId=6)&totalRecordCount=1&xml=true
        #logger.debug("+++ request: %s", request)
        for item in request.split("&"):
            if "revocationReason" in item:
                revocation_reason = item.split("=")[-1]
            if "revokeAll" in item:
                serial_number = item.split("certRecordId=")[-1][:-1]
                #logger.debug("+++ serial_number: %s", serial_number)
        result, descr = mod_ldap.revoke_cert(serial_number, revocation_reason)
        if result:
            ret = '<?xml version="1.0" encoding="UTF-8" standalone="no"?><xml><header><dirEnabled>no</dirEnabled><error/><revoked>yes</revoked><totalRecordCount>1</totalRecordCount></header><fixed/><records><record><error/><serialNumber>' + serial_number + '</serialNumber></record></records></xml>'
        else:
            ret = '<?xml version="1.0" encoding="UTF-8" standalone="no"?><xml><header/><fixed><errorDetails>'+ descr + '</errorDetails><authorityName>Certificate Manager</authorityName><requestStatus>6</requestStatus></fixed><records/></xml>'
        return [ret.encode()]
    elif '/ca/agent/ca/doUnrevoke' in environ['REQUEST_URI']: # 1.7
        start_response('200 OK', [('Content-Type', 'application/xml;charset=UTF-8')])
        for item in request_body.decode().split("&"):
            if "serialNumber" in item:
                serial_number = item.split("=")[-1]
                break
        result, descr = mod_ldap.unrevoke_cert(serial_number)
        if result:
            ret = '<?xml version="1.0" encoding="UTF-8" standalone="no"?><xml><header><dirEnabled>no</dirEnabled><serialNumber>' + serial_number +'</serialNumber><unrevoked>yes</unrevoked></header><fixed/><records/></xml>'
        else:
            ret = '<?xml version="1.0" encoding="UTF-8" standalone="no"?><xml><header><dirEnabled>no</dirEnabled><error>' + descr + '</error><serialNumber>' + serial_number + '</serialNumber><unrevoked>no</unrevoked></header><fixed/><records/></xml>'
        return [ret.encode()]
    elif environ['PATH_INFO'] == '/rest/certrequests': # /ca/rest/certrequests?issuer-id=bf2bf802-43c4-4cd8-ac09-5bd0b47b2023
        if environ.get('REQUEST_METHOD') == "POST":
            issuer_id = environ['QUERY_STRING'].split('=')[1] if 'issuer-id' in environ['QUERY_STRING'] else "" # str
            logger.info("+++> issuer_id: %s", issuer_id)
            if environ['CONTENT_TYPE'] == 'application/json':
                req_dct = json.loads(request_body.decode())
                logger.info("+++> req_dct: %s", req_dct) #  {'ProfileID': 'IECUserRoles', 'Renewal': False, 'RemoteHost': '', 'RemoteAddress': '', 'In
                profile_id = req_dct["ProfileID"] # 'IECUserRoles'
                cert_req_pem = req_dct['Input'][0]['Attribute'][1]['Value'] # str
                logger.info("+++> cert_req_pem: %s", cert_req_pem) # -----BEGIN CERTIFICATE REQUEST-----MIICcz
                cert_req_type = req_dct['Input'][0]['Attribute'][0]['Value'] # pkcs10
                new_serial = mod_ldap.get_next_serial() # int
                logger.info("+++> new_serial: %s", new_serial)
                result, cert_pem = mod_nss.new_user_cert_pem(cert_req_pem, new_serial, issuer_id)
                logger.debug("+++> result: %s cert_pem: %s", result, cert_pem)

            else: #xml 1.7
                #logger.debug("+++ issuer_id: %s", issuer_id) # c54356a1-9222-45b4-8d3f-91b8edaac1c4
                req_ordered_dict = xmltodict.parse(request_body)
                logger.info("+++ req_ordered_dict: %s", req_ordered_dict) # OrderedDict([('CertEnrollmentRequest', OrderedDict([('ProfileID', 'IECUserRoles'), ('Input', OrderedDict([('@id', 'i1')...
                profile_id = req_ordered_dict['CertEnrollmentRequest']['ProfileID']
                cert_req_pem = req_ordered_dict['CertEnrollmentRequest']['Input']['Attribute'][1]['Value'] # -----BEGIN CERTIFICATE REQUEST-----....
                #---email---
                #logger.info("+++ type:%s, cert_req_pem:%s", type(cert_req_pem), cert_req_pem)
                #cert_req_obj = mod_x509.get_csr_obj(cert_req_pem)
                #subj = cert_req_obj.subject
                #logger.info("+++ subj:%s", subj.rfc4514_string())
                #subj_lst = get_subject_lst(subj)
                #---email---
                cert_req_type = req_ordered_dict['CertEnrollmentRequest']['Input']['Attribute'][0]['Value']
                #logger.debug("+++ cert_req_pem: %s", cert_req_pem) # -----BEGIN CERTIFICATE REQUEST-----....
                new_serial = mod_ldap.get_next_serial()
                logger.info("+++ new_serial: %s", new_serial)
                result, cert_der = mod_nss.new_user_cert_der(cert_req_pem, new_serial, issuer_id)
                logger.debug("+++cert_der: %s", cert_der)
            if result:
                cert_req_id = mod_ldap.get_next_req_id()
                logger.debug("+++cert_req_id: %s", cert_req_id)
                if mod_ldap.insert_cert(new_serial, cert_pem, cert_req_id, profile_id):
                    mod_ldap.insert_cert_request(cert_req_id, cert_req_pem, profile_id, environ['REMOTE_ADDR'], cert_req_type, issuer_id) # TODO что еще не хватает
                    req_url = environ.get('REQUEST_SCHEME') + "://" + environ.get('HTTP_HOST') + "/ca/rest/certrequests/" + str(cert_req_id)
                    cert_url = environ.get('REQUEST_SCHEME') + "://" + environ.get('HTTP_HOST') + "/ca/rest/certs/" + str(new_serial)
                    response = {"total": 1, "entries": [{"requestType": "enrollment", "requestStatus": "complete", "requestURL": req_url,
                                                         "realm": None, "certId": hex(new_serial), "certURL": cert_url,
                                                         "certRequestType": cert_req_type,
                                                         "operationResult": "success", "errorMessage": None}],
                                "Link": []}
                    logger.debug("+++ response %s", response) # +++ response {'total': 1, 'entries':....
                    start_response('200 OK', [('Content-Type', 'application/json')])
                    return [json.dumps(response).encode()]
    # ipa cert-status <req_id>
    elif re.match(r'/rest/certrequests/*', environ['PATH_INFO']):
        # 'REQUEST_METHOD': 'GET' 'HTTP_ACCEPT': 'application/json'
        logger.info("https://github.com/dogtagpki/pki/wiki/PKI-CA-Review-Certificate-Request-REST-API")
        req_id = environ['PATH_INFO'].split('/')[-1]
        result = mod_ldap.get_request_entry(req_id, "requestType", "requestState") # result: {'requestType': [b'enrollment'], 'requestState': [b'complete']}
        if result and result['requestType'][0] == b'enrollment':
            serial = mod_ldap.get_serial_by_request(req_id)
            #logger.debug("+++ result: %s serial: %s", result, serial)
            response = {"requestID": req_id, "requestType": "enrollment", "requestStatus": "complete",
                        "requestURL": "https://ipasrv.testdomain.test/ca/rest/certrequests/%s" % req_id,
                        "certId": serial, "certURL": "https://ipasrv.testdomain.test/ca/rest/certs/%s" % serial,
                        "certRequestType": "pkcs10", "operationResult": "success", "requestId": hex(int(req_id))}
            start_response('200 OK', [('Content-Type', 'application/json')])
        else:
            response = {"Attributes": {"Attribute": [{"name": "requestId","value": req_id}]},
                        "ClassName":"com.netscape.certsrv.request.RequestNotFoundException",
                        "Code": 404, "Message": "Request ID 0x%x not found" % int(req_id)}
            start_response('404 Not Found', [('Content-Type', 'application/json')])
        logger.debug("+++ cert-status response %s", response)
        return [json.dumps(response).encode()]
    elif environ.get('REQUEST_URI', '') == "/ca/admin/ca/getStatus":
        # Для ipa-pki-wait-running, systemd конфига, который проверяет, что демон pki-tomcatd запущен и отвечает
        start_response('200 OK', [('Content-Type', 'application/json')])
        #https://github.com/dogtagpki/pki/wiki/GetStatus-Service
        body = {'Response': {'State': '1', 'Type': 'CA', 'Status': 'running', 'Version': '11.2.1', 'ProductVersion': 'Astra Certificate System'}}
        return [json.dumps(body).encode()]
    #elif environ.get('REQUEST_URI',"") == "/ca/ee/ca//profileList?xml=true":
    elif environ.get('PATH_INFO', '') == "/ee/ca/profileList": # TODO: сделать реальные шаблоны
        # curl -k http://ipasrv.testdomain.test:8080/ca/ee/ca/profileList?xml=true -i
        start_response('200 OK', [('Content-Type', 'text/xml')])
        f = open("/usr/share/astra-ca/profileList.xml", "r")
        body = f.read()
        logger.debug("+++ response %s", body[0:100])
        return [body.encode()]
    elif environ['PATH_INFO'] == "/ee/ca/profileSubmit":
        #request_body = b'profileId=caSubsystemCert&cert_request_type=pkcs10&cert_request=-----BEGIN+CERTIFICATE+REQUEST-----...-----END+CERTIFICATE+REQUEST-----%0A&xml=true'
        request_dct = parse_request_body(request_body, decode=True)
        cert_request_type = request_dct['cert_request_type']
        cert_request_pem = unquote(request_dct['cert_request'].replace("+", " "))
        logger.info("+++ cert_request_pem %s", cert_request_pem)
        xml = request_dct['xml']
        profile_id = request_dct['profileId']
        new_serial = mod_ldap.get_next_serial()
        logger.debug("+++ new_serial: %s %s", new_serial, type(new_serial)) # 1 <class 'int'>
        issuer_id = "" # "caSigningCert cert-pki-ca"
        cert_pem = mod_nss.new_server_cert_pem(cert_request_pem.encode(), new_serial, issuer_id)
        logger.debug("+++ cert_pem: %s", cert_pem) # b'-----BEGIN CERTIFICATE-----\\nMIIDGzCCAgOgAwIBAgIBAzANBgkqhkiG9w0BAQ
        cert_req_id = mod_ldap.get_next_req_id()
        logger.debug("+++ cert_req_id: %s %s", cert_req_id, type(cert_req_id)) # 1 <class 'int'>
        if cert_pem:
            mod_ldap.insert_cert(new_serial, cert_pem, cert_req_id, profile_id)
            res = mod_ldap.insert_cert_request(cert_req_id, cert_request_pem, profile_id, environ['REMOTE_ADDR'], cert_request_type, issuer_id)
            start_response('200 OK', [('Content-Type', 'text/xml')])
            logger.debug("+++ result: %s", [res, type(res)]) # [(105, [], 7, []), <class 'tuple'>]
            response = '<?xml version="1.0" encoding="UTF-8" standalone="no"?><XMLResponse><Status>2</Status><Error/><RequestId>' + str(cert_req_id) + '</RequestId></XMLResponse>'
        else:
            start_response('500 Internal Error', [('Content-Type', 'text/xml')])
            response = '<?xml version="1.0" encoding="UTF-8" standalone="no"?><XMLResponse><Status>1</Status><Error>Invalid Request</Error></XMLResponse>'
        logger.debug("+++ response: %s", response) # <?xml version="1.0" encoding="UTF-8" standalone="no"?><XMLResponse><Status>2< ....
        return [response.encode()]
    elif environ['PATH_INFO'] == "/ee/ca/profileSubmitSSLClient":
        #request_body = b'profileId=caIPAserviceCert&cert_request_type=pkcs10&cert_request=-----BEGIN+CERTIFICATE+REQUEST-----...-----END+CERTIFICATE+REQUEST-----%0A&xml=true'
        request_dct = parse_request_body(request_body, decode=True)
        #logger.info("+ %s", request_dct)
        cert_request_type = request_dct['cert_request_type']
        cert_request = request_dct['cert_request'].replace('+', ' ')
        cert_req_pem = unquote(cert_request)
        xml = request_dct['xml']
        profile_id = request_dct['profileId']
        logger.debug("+++ cert_req_pem:%s", cert_req_pem)
        new_serial = mod_ldap.get_next_serial()
        #logger.debug("+++ new_serial: %s %s", new_serial, type(new_serial)) # 1 <class 'int'>
        issuer_id = "" # "caSigningCert cert-pki-ca"
        cert_pem = mod_nss.new_server_cert_pem(cert_req_pem.encode(), new_serial, issuer_id)
        #logger.debug("+++ cert_pem: %s", [cert_pem]) # [b'-----BEGIN CERTIFICATE-----\\nMIIDGzCCAgOgAwIBAgIBAzANBgkqhkiG9w0BAQ
        cert_req_id = mod_ldap.get_next_req_id()
        #logger.debug("+++ cert_req_id: %s %s", cert_req_id, type(cert_req_id)) # 1 <class 'int'>
        if cert_pem:
            output_value = mod_x509.get_public_bytes_b64(cert_pem)
            #logger.debug("+++ output_value: %s ", output_value)
            mod_ldap.insert_cert(new_serial, cert_pem, cert_req_id, profile_id)
            subject = mod_ldap.insert_cert_request(cert_req_id, cert_req_pem, profile_id, environ['REMOTE_ADDR'], cert_request_type, issuer_id)
            start_response('200 OK', [('Content-Type', 'application/xml')])
            #logger.debug("+++ result: %s", [subject, type(subject)])
            response = '<?xml version="1.0" encoding="UTF-8" standalone="no"?><XMLResponse><Status>0</Status><Requests><Request><Id>' + str(cert_req_id) + '</Id><SubjectDN>' + subject + '</SubjectDN><serialno>' + str(new_serial) + '</serialno><b64>' + output_value.decode() + '</b64></Request></Requests></XMLResponse>'
        else:
            start_response('500 Internal Error', [('Content-Type', 'application/xml')])
            response = '<?xml version="1.0" encoding="UTF-8" standalone="no"?><XMLResponse><Status>1</Status><Error>Invalid Request</Error></XMLResponse>'
        #logger.debug("+ response: %s", response) # <?xml version="1.0" encoding="UTF-8" standalone="no"?><XMLResponse><Status>2< ....
        return [response.encode()]
    elif environ['PATH_INFO'] == "/agent/ca/profileReview":
        # 'QUERY_STRING': 'requestId=15&xml=true'
        request_id = query_dct['requestId'] #'1'
        csr_dct = mod_ldap.get_csr_entry(request_id) # Извлечь запись запрос из LDAP
        subject = csr_dct['extdata-subject'][-1].decode()
        req = csr_dct['extdata-cert-005frequest'][-1].decode()
        req_id = csr_dct['cn'][-1].decode()
        req_type = csr_dct['extdata-cert--005frequest--005ftype'][-1].decode()
        profile = csr_dct['extdata-profileid'][-1].decode()
        admin = csr_dct['extdata-profileapprovedby'][-1].decode()
        remote_ip = remote_host = environ['REMOTE_ADDR']
        create_time = mod_ldap._convert_time(csr_dct['dateOfCreate'][-1].decode(), inform="%Y%m%d%H%M%SZ", outform="%a %b %d %H:%M:%S %Y")
        modify_time = mod_ldap._convert_time(csr_dct['dateOfModify'][-1].decode(), inform="%Y%m%d%H%M%SZ", outform="%a %b %d %H:%M:%S %Y")
        logger.debug("+++ params %s", [subject, req, req_id, profile, remote_ip, create_time, modify_time])
        cert_der = mod_ldap.get_cert_by_request_id(req_id) #b'0\\x82\\x03\\x0b0\\x82\\x01\\xf3\\xa0\\x03\\x02\
        #logger.info("+++ cert_der %s", cert_der)
        cert_obj = mod_x509.get_cert_obj(cert_der)
        output_value = b64encode(cert_der)#b'MIIDCzCCAfOgAwIBAgIBAjANB
        request_status = "complete"
        error_code = '0'
        notbefore = cert_obj.not_valid_before_utc.strftime("%Y-%m-%d %H:%M:%S") # '2026-02-03 14:26:40'
        notafter = cert_obj.not_valid_after_utc.strftime("%Y-%m-%d %H:%M:%S")
        key_type = "RSA - " + cert_obj.public_key_algorithm_oid.dotted_string
        key_len = cert_obj.public_key().key_size # int
        logger.info("-#- subject %s", cert_obj.subject.rfc4514_string())
        pkpb = mod_x509.get_cert_pub_key_der(cert_obj)
        key = mod_x509.split_hex(str(pkpb))
        akid_ext_obj = mod_x509.get_cert_ext(cert_obj, "authorityKeyIdentifier")
        if akid_ext_obj:
            akid = mod_nss.der_to_hex(akid_ext_obj.key_identifier)
        else:
            akid = "TODO" # Добавить расширение AKId при выпуске сертификата
        aia = """Record #0
Method:1.3.6.1.5.5.7.48.1
Location Type:URIName
Location:http://ipa-ca.testdomain.test/ca/ocsp
Enable:true"""
        resp_dct = {"subject": subject, "notbefore": notbefore, "notafter": notafter, "key_type": key_type, "key_len": key_len, "key": key,
                    "akid_crit": "false", "akid": akid, "aia_crit": "false", "aia": aia, "ku_crit": "true", "ku_digital_signature": "true", "ku_non_repudiation": "false",
                    "ku_key_encipherment": "true", "ku_data_encipherment": "true", "ku_key_agreement": "false", "ku_key_cert_sign": "false", "ku_key_crl_sign": "false",
                    "ku_encipher_only": "false", "ku_decipher_only": "false", "eku_crit": "false", "eku_oids": "1.3.6.1.5.5.7.3.2",
                    "sign_alg": "SHA256withRSA", "req_type": req_type, "req": req, "modify_time": modify_time, "remote_ip": remote_ip, "approved": admin, "profile":profile,
                    "remote_host": remote_host, "visible": "true", "req_id": req_id, "create_time": create_time,
                    "output_value": output_value.decode(), "request_status": request_status, "error_code": error_code}
        logger.debug("-+- resp_dct %s", resp_dct)
        f = open("/usr/share/astra-ca/profileReview.xml", "r")
        body = f.read()
        response = body % resp_dct
        start_response('200 OK', [('Content-Type', 'text/xml')])
        # TODO: error_xml = "<xml><output><set><errorReason>Authentication Error</errorReason><errorCode>1</errorCode></set></output></xml>"
        return [response.encode()]

    elif environ['PATH_INFO'] == "/agent/ca/profileProcess":
        # request body: b'requestId=15&xml=true&op=approve'
        request_dct = parse_request_body(request_body)
        request_id = request_dct['requestId'].decode()
        request_status = "complete" # "pending", может быть что-то еще
        error_code = '0' # Если нет ошибок /usr/lib/certmonger/dogtag-ipa-ca-renew-agent-submit
        output_value = mod_ldap.get_cert_by_request_id(request_id, outform="base64")
        resp_dct = {"request_id": request_id,
                    "request_status": request_status,
                    "error_code": error_code,
                    "output_value": output_value.decode()}
        logger.info("+++ resp_dct: %s", resp_dct)
        mod_ldap.insert_cert_in_csr_entry(int(request_dct['requestId']), output_value)
        f = open("/usr/share/astra-ca/profileProcess.xml")
        body = f.read()
        response = body % resp_dct
        logger.info("+++ response: %s", response)
        start_response('200 OK', [('Content-Type', 'text/xml')])
        return [response.encode()]
    elif environ.get('PATH_INFO', '') == '/ee/ca/displayCertFromRequest':
        #GET /ca/ee/ca/displayCertFromRequest?requestId=19&importCert=true&xml=true HTTP/1.1
        request_id = query_dct['requestId']
        port = environ['SERVER_PORT'] # 8080
        host = environ['SERVER_NAME'] # ipasrv.testdomain.test
        cert_der = mod_ldap.get_cert_by_request_id(request_id)
        logger.info("+++ cert_der: %s", cert_der)
        logger.info("+++ type: %s", type(cert_der))
        cert_obj = mod_x509.get_cert_obj(cert_der)
        md5hex = mod_x509.get_cert_fingerprint(cert_obj, alg="MD5", outform="hex")
        sha1hex = mod_x509.get_cert_fingerprint(cert_obj, alg="SHA1", outform="hex")
        sha256hex = mod_x509.get_cert_fingerprint(cert_obj, alg="SHA256", outform="hex")
        sha512hex = mod_x509.get_cert_fingerprint(cert_obj, alg="SHA512", outform="hex")
        cert_fingerprint = "MD5:\n       %s\nSHA1:\n        %s\nSHA256:\n        %s\nSHA512:\n        %s" % (md5hex, sha1hex, sha256hex, sha512hex)
        ca_cert_der = mod_nss.get_cert_chain("caSigningCert cert-pki-ca") # bytes
        ca_path_chain = []
        for der in ca_cert_der:
            ca_path_chain.append(mod_x509.get_cert_obj(der))

        pkcs7_chain_base64 = mod_x509.cert_chain2pkcs7([cert_obj] + ca_path_chain, "base64").decode()
        serial_no = cert_obj.serial_number # int
        cert_pem = mod_x509.get_cert_pem(cert_obj) # bytes
        t1 = time.time()
        #cert_pretty_print = mod_x509.pretty_print(cert_pem) # str TODO проверить работоспособность
        cert_pretty_print = mod_x509.cert_pretty_print(cert_obj) #str
        t2 = time.time()
        logger.info("+++ dt=%f", (t2-t1))
        base64_cert = cert_pem.decode() # str
        resp_dct = dict(request_id=request_id, port=port, agent_host=host, host=host, agent_port=port,
                        cert_fingerprint=cert_fingerprint, pkcs7_chain_base64=pkcs7_chain_base64,
                        serial_no=serial_no, cert_pretty_print=cert_pretty_print, base64_cert=base64_cert)
        with open("/usr/share/astra-ca/displayCertFromRequest.xml") as f:
            body = f.read()
        response = body % resp_dct
        logger.info("+++ response: %s", response)
        start_response('200 OK', [('Content-Type', 'text/xml')])
        return [response.encode()]
    elif re.match(r'/rest/profiles/*', environ['PATH_INFO']): # [25/31]: importing IPA certificate profiles
        # Никак не обрабатывается, но с FreeIPA работает TODO
        #logger.info("-&- request: %s", environ['PATH_INFO'])
        start_response('200 OK', [('Content-Type', 'application/json')])
        return [b'']
    else:
        # По умолчанию
        start_response('200 OK', [('Content-Type', 'text/html')])
        logger.info("++++ NO API")
        return [b'<html><p>REQUEST_METHOD: ', environ['REQUEST_METHOD'].encode(),
                b"<p>QUERY_STRING: ", environ['QUERY_STRING'].encode(), 
                b'<p>REQUEST_URI: ', environ['REQUEST_URI'].encode(),
                b'</html>']
