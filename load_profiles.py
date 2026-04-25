#!/usr/bin/python3
"""Импорт профайлов сертификатов DogTag в LDAP"""

import os
import sys
import ldap
import ldap.modlist as modlist


#pki_profiles_in_ldap = True
#pki_ds_bind_dn=cn=Directory Manager
#pki_ds_ldap_port = 389
#pki_ds_ldaps_port = 636
#pki_ds_password = 12345678

PATH_DIR = "/usr/share/pki/profiles/ca"

def init_db(port=389, bindpw="12345678"):
    """Подключение к базе данных LDAP"""
    global LDAP_DB
    LDAP_DB = ldap.initialize('ldap://localhost:' + str(port))
    try:
        LDAP_DB.bind_s("cn=Directory Manager", bindpw)
    except ldap.SERVER_DOWN:
        print("LDAP server is down")
        return False
    else:
        print("+ db_init")
        return True

def insert_one_profile(profile):
    """Содержимое файла профайла profile вставить в базу данных LDAP"""
    profile_path = os.path.join(PATH_DIR, profile)
    with open(profile_path, "rb") as profile_file:
        profile_content = profile_file.read()
    profile_name = profile.split(".")[0]
    ldap_dn = 'cn=%s,ou=certificateProfiles,ou=ca,o=ipaca' % profile_name
    entry = {'objectClass':[b'top', b'certProfile'],
             'cn':profile_name.encode(),
             'certProfileConfig':profile_content,
             'classId':b'caEnrollImpl'
            }
    attrs = modlist.addModlist(entry, ldap_dn)
    print(" attrs:", attrs)
    try:
        LDAP_DB.add_s(ldap_dn, attrs)
    except Exception as exc:
        print("! add_profile", exc)
    else:
        print("+ insert_profile %s" % profile)


def insert_profiles():
    """Вставить директорию профайлов"""
    profiles_lst = os.listdir(PATH_DIR)
    for profile in profiles_lst:
        insert_one_profile(profile)

if __name__ == "__main__":
    if len(sys.argv) == 1:
        print("Usage:")
        print("%s <port> <bind_pw>" % sys.argv[0])
        print("Example:")
        print("%s 389 12345678" % sys.argv[0])
        sys.exit(1)
    init_db(sys.argv[1], sys.argv[2])
    insert_profiles()
    LDAP_DB.unbind()
