#!/usr/bin/python3

from .mod_x509 import certutil_from_dict

def test_cmd_from_dict():
    """pytest-3"""
    issuer_nickname = "caSigningCert cert-pki-ca"
    valid = 12
    #result = "certutil -C -c issuer_nickname -i /dev/shm/tmpcsr.der -o /dev/shm/tmpcert.der --extKeyUsage clientAuth,critical -m 1234 -v valid -d /etc/pki/astra-ca/nssdb -f /etc/pki/astra-ca/nssdb/pwdfile.txt"
    result = 'certutil -C -c "caSigningCert cert-pki-ca" -i /dev/shm/tmpcsr.der -o /dev/shm/tmpcert.der --extKeyUsage clientAuth,critical -m 32 -v 12 -d /etc/pki/astra-ca/nssdb -f /etc/pki/astra-ca/nssdb/pwdfile.txt'
    cmd_dct = {
        "certutil": "-C",
        "-c": issuer_nickname,
        "-i": "/dev/shm/tmpcsr.der",
        "-o": "/dev/shm/tmpcert.der",
        "--extKeyUsage": "clientAuth,critical",
        "-m": 32,
        "-v": valid,
        "-d": "/etc/pki/astra-ca/nssdb",
        "-f": "/etc/pki/astra-ca/nssdb/pwdfile.txt"
    }
    assert result == certutil_from_dict(cmd_dct)


