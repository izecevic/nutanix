# import functions
from nutanix_move_functions import *
move_url="10.68.40.42"
source_provider="pc-blanchefleur - workload consultants 2_vm"
target_provider="Vortirgen - PE"
source_vm_name="bastion"
existing_plan_name="Migration-1"
plan_name="igor-test"

#connect
move = move_connect(move_url, "nutanix", "t%^1XXZ@ihpuA6Oe")
response = requests.post(f"{move['move_url']}/providers/list",headers=move["headers"], json={"EntityType": "VM"}, verify=False)
#print(response.json())

#providers
list_providers = move_list_providers(move)
#print(list_providers)
#print(json.dumps(json.loads(list_providers.content),indent=4))
#print(json.dumps(list_providers, indent=4))


# get plan
get_plan=move_get_plan(move, existing_plan_name)
#print(json.dumps(get_plan, indent=4))

# get provider
get_source_provider = move_get_provider(move, source_provider)
get_target_provider = move_get_provider(move, target_provider)
#print(get_provider)
source_provider_uuid=get_source_provider['UUID']
target_provider_uuid=get_target_provider['UUID']
print("source_provider_uuid", source_provider_uuid)
print("target_provider_uuid", target_provider_uuid)
#print("source_cluster_uuid", source_cluster_uuid)


# get source cluster uuid
#source_cluster_uuid=move_get_source_cluster_uuid(get_source_provider, workload=None, cluster_name="blanchefleur")
#print("source_cluster_uuid", source_cluster_uuid)


vm_target_storage_container_uuid="9d246f2d-8317-4574-9815-f06a39c29881"
vm_target_cluster_uuid="f0e1c3d5-4b7a-4e6c-8f9a-2d3e4f5a6b7c"
vm_target_network_uuid="13fba7be-a8c4-4547-9d95-e0d5638bd5fe"
print("vm_target_storage_container_uuid", vm_target_storage_container_uuid)
print("vm_target_cluster_uuid", vm_target_cluster_uuid)
print("vm_target_network_uuid", vm_target_network_uuid)


# list workloas
#list_workloads = move_list_workloads(move, provider_uuid)
#print(json.dumps(list_workloads,indent=4))
#for vm in list_workloads:
#    print(vm['VMName'], vm['VMUuid'])

#get vm
get_vm_source_provider = move_get_workload(move, source_provider_uuid , source_vm_name)
#print(json.dumps(get_vm_source_provider,indent=4))
vm_uuid=get_vm_source_provider['vm_uuid']
vm_source_network_uuid=get_vm_source_provider['network_id']
print("vm_uuid", vm_uuid)
print("vm_source_network_uuid", vm_source_network_uuid)


#create plan
source_cluster_uuid = "000642ef-2bf2-5cf7-5b93-7cc255ec3588"
create_migration_plan=move_create_plan(move, plan_name, source_provider_uuid, target_provider_uuid,
                     target_cluster_uuid=vm_target_cluster_uuid, source_cluster_uuid=source_cluster_uuid,
                     storage_container_uuid=vm_target_storage_container_uuid, vm_uuid=vm_uuid, 
                     source_network_id=vm_source_network_uuid, target_network_uuid=vm_target_network_uuid,
                     guest_prep_mode="auto", install_ngt=False, schedule_epoch=0)

print(json.dumps(create_migration_plan, indent=4))

# start plan
start_plan=move_start_plan(move, create_migration_plan['plan_uuid'])

#disconnect
#disconnect= move_disconnect(move)
#print(list_providers.json())

