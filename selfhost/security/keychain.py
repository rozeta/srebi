"""Store one randomly generated wrapping key per installation in the login Keychain.
Called on a private pipe. Refuse terminal output. Never accept a key in argv.
"""
import ctypes as c
import os
import re
import sys
if sys.platform!='darwin' or os.isatty(1) or len(sys.argv)!=3 or not re.fullmatch('[a-f0-9]{32}',sys.argv[1]):
    sys.exit(2)
lib=c.CDLL('/System/Library/Frameworks/Security.framework/Security')
service=b'Postroom local vault v1'
account=sys.argv[1].encode('ascii')
pre=(None,len(service),service,len(account),account)
types=[c.c_void_p,c.c_uint32,c.c_char_p,c.c_uint32,c.c_char_p]
lib.SecKeychainFindGenericPassword.argtypes=types+[c.POINTER(c.c_uint32),c.POINTER(c.c_void_p),c.c_void_p]
lib.SecKeychainAddGenericPassword.argtypes=types+[c.c_uint32,c.c_char_p,c.c_void_p]
lib.SecKeychainItemFreeContent.argtypes=[c.c_void_p,c.c_void_p]
if sys.argv[2]=='create':
    data=os.urandom(32)
    err=lib.SecKeychainAddGenericPassword(*pre,len(data),data,None)
    if err:sys.exit(3)
elif sys.argv[2]!='read':
    sys.exit(2)
p=c.c_void_p()
n=c.c_uint32()
err=lib.SecKeychainFindGenericPassword(*pre,c.byref(n),c.byref(p),None)
if err or n.value!=32:sys.exit(4)
try:
    os.write(1,c.string_at(p,32))
finally:
    lib.SecKeychainItemFreeContent(None,p)
