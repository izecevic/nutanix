""" creates an AHV vm from an image, with name, vCPU, memory and network.

    Example:
        python create_vm.py -p pc-blanchefleur.emeagso2026.local -u admin \
            -n web01 -i <image name> --cluster blanchefleur --subnet vlan-147-gsomove \
            --vcpus 2 --memory 4 --power-on


        with a static IP (managed subnet / AHV IPAM):
            ... --ip 10.68.147.50
"""

import json
import getpass
import argparse

from nutanix_vmm_functions import pc_connect, create_vm_from_image, get_vm


def main(prism_central, username, password, vm_name, image, cluster, subnet, vcpus, memory_gb,
         cores_per_socket=1, disk_size_gb=None, boot_type="LEGACY", power_on=False, ip_address=None):
    pc = pc_connect(prism_central, username, password)

    result = create_vm_from_image(
        pc, vm_name, image, cluster, subnet,
        vcpus=vcpus, memory_gb=memory_gb, cores_per_socket=cores_per_socket,
        disk_size_gb=disk_size_gb, boot_type=boot_type, power_on=power_on,
        ip_address=ip_address,
    )
    print(f"vm {vm_name} -> {result['vm_ext_id']} (task {result['task_ext_id']})")

    vm, _ = get_vm(pc, result["vm_ext_id"])
    print(json.dumps({key: vm.get(key) for key in
                      ("name", "extId", "powerState", "numSockets", "numCoresPerSocket", "memorySizeBytes")}, indent=4))


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("-p", "--prism_central", required=True, help="Prism Central IP or FQDN.")
    parser.add_argument("-u", "--username", default="admin", help="Prism Central username.")
    parser.add_argument("-n", "--name", required=True, help="VM name.")
    parser.add_argument("-i", "--image", required=True, help="Image name in the Prism Central image library.")
    parser.add_argument("--cluster", required=True, help="Cluster name where the VM is created.")
    parser.add_argument("--subnet", required=True, help="Subnet name for the VM nic.")
    parser.add_argument("--vcpus", type=int, required=True, help="Total number of vCPUs.")
    parser.add_argument("--memory", type=float, required=True, help="Memory in GiB.")
    parser.add_argument("--cores-per-socket", type=int, default=1, help="Cores per socket (default 1).")
    parser.add_argument("--disk-size", type=float, help="OS disk size in GiB (default: image size).")
    parser.add_argument("--uefi", action="store_true", help="UEFI boot (default: legacy BIOS).")
    parser.add_argument("--power-on", action="store_true", help="Power on the VM after creation.")
    parser.add_argument("--ip", help="Static IP reserved on the nic (managed subnet / AHV IPAM only).")
    args = parser.parse_args()

    pwd = getpass.getpass(f"Password for {args.username}: ")
    main(args.prism_central, args.username, pwd, args.name, args.image, args.cluster, args.subnet,
         args.vcpus, args.memory, args.cores_per_socket, args.disk_size,
         "UEFI" if args.uefi else "LEGACY", args.power_on, args.ip)