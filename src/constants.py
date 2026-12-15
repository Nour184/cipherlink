""" Shared constants (AES/RSA key sizes, host, port, paths) """

import struct
from pathlib import Path

#********************************** paths *****************************************
BASE_DIR = Path(__file__).resolve().parent.parent
KEYSTORE_DIR = BASE_DIR / "keystore"
KEYS_DIR = KEYSTORE_DIR / "keys"
USERS_DB_PATH = KEYSTORE_DIR / "users.json"
CERTS_DIR = BASE_DIR / "keystore" / "certificates"
KNOWN_HOSTS_PATH = KEYSTORE_DIR / "known_hosts.json"

#****************************** Network configs ***********************************
DEFAULT_HOST = "127.0.0.1"
DEFAULT_PORT = 5000
SOCKET_TIMEOUT = 30.0                  #no of secs before blocking socket calls time out
MAX_CONNECTIONS = 10                  
ENCODING = "utf-8"

HEADER_FORMAT = "!I"                   #network-byte order, unsigned 4-byte integer 
HEADER_SIZE = struct.calcsize(HEADER_FORMAT)
MAX_PACKET_SIZE = 1024 * 1024          #safety threshold for malwared/oversized packets

#***************************** Protocol Msgs definition ****************************
MSG_TYPES = {
    "CLIENT_MATE", "SERVER_MATE", "KEY_EXCHANGE", "KEY_ACK", 
    "REQ_AUTH", "AUTH_STAT", "MSG", "KILL_MATE", "CODE_RED"
}

#**************************** Cryptographic Defaults ********************************
""" (hashing, blk ciphers,...etc) constants """


#*************************** Authentication Defaults ********************************** 
SALT_SIZE = 16


# Public key (RSA) - NIST SP 800-131A: RSA keys below 2048 bits are disallowed
RSA_KEY_SIZE = 2048
RSA_MIN_KEY_SIZE = 2048