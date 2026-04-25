#!/usr/bin/python3

"""Библиотека функций для работы с профилями сертификатов"""

import hashlib


def parse_value(value:str) -> dict:
    """Преобразовать значение расширения сертификата в словарь"""
    value_lst = value.split(",") # ['critical', 'CA:true', 'pathlen:1']
    value_dct = {}
    for item in value_lst:
        lst = item.split(":")
        if len(lst) > 1:
            value_dct[lst[0].strip()] = lst[1].strip()
        else:
            value_dct[lst[0].strip()] = True
    return value_dct # {'critical': True, 'CA': 'true', 'pathlen': '1'}

def echo_basic_constraints(basicconstraints:str) -> str: # basicConstraints=critical,CA:true,pathlen:1
    """-2
    Is this a CA certificate [y/N]?
    Enter the path length constraint, enter to skip [<0 for unlimited path]: >
    Is this a critical extension [y/N]?
    """
    value_dct = parse_value(basicconstraints)
    if value_dct == {}:
        raise ValueErorr("* Empty value")
    echo = ""
    if value_dct['CA'].lower() == 'true':
        echo += 'y\n'
    else:
        echo +='N\n'
    echo += value_dct.get('pathlen','') +'\n'
    if value_dct.get('critical'):
        echo +='y\n'
    else:
        echo +='N\n'
    return echo # 'y\n1\ny\n'

def test_echo_basic_constraints():
    values_lst = ["critical, CA:true", "critical, CA:true, pathlen:0", "critical, CA: true, pathlen: 1", "CA:FALSE"]
    prove_result_lst = ['y\n\ny\n', 'y\n0\ny\n', 'y\n1\ny\n', 'N\n\nN\n']
    for i in range(len(values_lst)):
        assert prove_result_lst[i] == echo_basic_constraints(values_lst[i])

def echo_authority_key_id_extension(authority_key_id_extension:str) -> str: # authorityKeyIdentifier = keyid:0xf26d64b9802bcf12d2dcd952ad9a2c11c14486df
    """-3
    Enter value for the authKeyID extension [y/N]?
    0xf26d64b9802bcf12d2dcd952ad9a2c11c14486df

    Функция реализована только для параметра keyid. TODO: issuer:always
    """
    value_dct = parse_value(authority_key_id_extension)
    if value_dct == {}:
        raise ValueError("* Empty value")
    echo = ""
    if value_dct.get('keyid'):
        echo += value_dct['keyid'] + '\n'
    else:
        echo += "N\n"
    return echo # 0xf26d64b9802bcf12d2dcd952ad9a2c11c14486df

def echo_subject_key_id_extension(subject_key_id_extension:str, subject:str) -> str: # subjectKeyIdentifier = hash
    """--extSKID
       Adding Subject Key ID extension.
       Enter value for the key identifier fields,enter to omit:
       0x2da9c7daa04de0afb4ae1081863263057fb6c76d
       Is this a critical extension [y/N]?
       y
    """
    value_dct = parse_value(subject_key_id_extension)
    if value_dct == {}:
        raise ValueError("* Empty value")
    echo = ""
    if value_dct.get('hash'):
        sha1 = hashlib.sha1(subject.encode()).hexdigest()
        echo += "0x" + sha1 + '\n'
    elif subject_key_id_extension == 'none':
        echo += "\n"
    else:
        raise ValueError("* Wrong hash value")
    if value_dct.get('critical'):
        echo +='y\n'
    else:
        echo +='N\n'
    return echo # '0x2da9c7daa04de0afb4ae1081863263057fb6c76d\nN\n'

def test_echo_subject_key_id_extension():
    values_lst = ["critical,hash", "none", "hash"]
    prove_result_lst = ['0x2da9c7daa04de0afb4ae1081863263057fb6c76d\ny\n', '\nN\n', '0x2da9c7daa04de0afb4ae1081863263057fb6c76d\nN\n']
    for i in range(len(values_lst)):
        assert prove_result_lst[i] == echo_subject_key_id_extension(values_lst[i], "CN=Certificate Authority,O=TESTDOMAIN.TEST")

