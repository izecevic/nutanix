# import functions
from nutanix_datapolicies_function import *
pc="10.68.253.59"
username="izecevic@emeagso2026.local"
password="Nutanix/4u"

session=pc_connect(pc, username, password)
print(session)
list_datapolicies=list_protection_policies(session)
print(json.dumps(list_datapolicies, indent=4))