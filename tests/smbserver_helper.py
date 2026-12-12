"""Tiny impacket SMB2 server used by test_smb_e2e (run as a subprocess)."""
import sys

from impacket import smbserver
from impacket.ntlm import compute_nthash

root, port = sys.argv[1], int(sys.argv[2])
srv = smbserver.SimpleSMBServer(listenAddress="127.0.0.1", listenPort=port)
srv.addShare("CORP", root, "corp data")
srv.addCredential("jdoe", 1001, "", compute_nthash("Summer2024!").hex())
srv.setSMB2Support(True)
srv.setLogFile("")
srv.start()
