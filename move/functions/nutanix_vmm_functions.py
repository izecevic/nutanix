""" Nutanix Prism Central v4 VMM helper functions (images and AHV vms).

    Same style as nutanix_datapolicies_functions.py, and reuses its session and task helpers:
        pc = pc_connect("pc01.local", "admin", "MyPassword")
        image_ext_id = get_image_ext_id(pc, "rocky-9")
        ...

    API: vmm v4.0 (/api/vmm/v4.0/ahv/config/vms, /api/vmm/v4.0/content/images).
    Models taken from the official Nutanix generated clients (ntnx-api-golang-clients).
"""

#region #*IMPORT
from nutanix_datapolicies_functions import (  #pylint: disable=unused-import
    pc_connect, _pc_request, _pc_list, wait_for_task, _created_ext_id_from_task,
    get_cluster_ext_id, get_subnet_ext_id, get_category_ext_id,
)
#endregion #*IMPORT


#region #*CONFIG
VMM_API_VERSION = "v4.0"   # GA version, same fields as v4.0.b1
GIB = 1024 ** 3
#endregion #*CONFIG


#region #*IMAGES
def list_images(pc, filter=None, limit=100): #pylint: disable=redefined-builtin
    """Lists all images of the Prism Central image library.

    Args:
        pc: dict returned by pc_connect.
        filter: OData filter, exp: "name eq 'rocky-9'".

    Returns:
        list of image dicts (name, extId, type, sizeBytes...).
    """
    params = {"$filter": filter} if filter else None
    return _pc_list(pc, f"/vmm/{VMM_API_VERSION}/content/images", params, limit)


def get_image_ext_id(pc, image_name):
    """Returns the extId of an image from its name.

    Raises:
        RuntimeError if not found.
    """
    images = list_images(pc, filter=f"name eq '{image_name}'")
    if not images:
        raise RuntimeError(f"Could not find image {image_name}")
    return images[0]["extId"]
#endregion #*IMAGES


#region #*VMS
def list_vms(pc, filter=None, select=None, limit=100): #pylint: disable=redefined-builtin
    """Lists all AHV vms (handles pagination).

    Args:
        pc: dict returned by pc_connect.
        filter: OData filter, exp: "name eq 'web01'".
        select: comma separated list of fields, exp: "name,extId,powerState".

    Returns:
        list of vm dicts.
    """
    params = {}
    if filter:
        params["$filter"] = filter
    if select:
        params["$select"] = select
    return _pc_list(pc, f"/vmm/{VMM_API_VERSION}/ahv/config/vms", params, limit)


def get_vm(pc, ext_id):
    """Retrieves one vm by extId.

    Returns:
        (vm dict, etag) - the etag is needed for power actions, update and delete (If-Match header).
    """
    response, headers = _pc_request(pc, "GET", f"/vmm/{VMM_API_VERSION}/ahv/config/vms/{ext_id}")
    return response.get("data") or {}, headers.get("ETag")


def get_vm_by_name(pc, name):
    """Finds a vm by its name.

    Raises:
        RuntimeError if not found.
    """
    vms = list_vms(pc, filter=f"name eq '{name}'")
    if not vms:
        raise RuntimeError(f"Could not find vm {name}")
    return vms[0]


def build_disk_from_image(image_ext_id, bus_type="SCSI", index=0, size_gb=None, container_ext_id=None):
    """Builds a vm disk cloned from an image.

    Args:
        image_ext_id: extId of the source image (from get_image_ext_id).
        bus_type: "SCSI" (default), "SATA", "IDE" or "PCI".
        index: disk index on the bus.
        size_gb: disk size in GiB; None keeps the image size (can only be bigger than the image).
        container_ext_id: storage container extId; None = cluster default.

    Returns:
        disk dict.
    """
    vm_disk = {
        "$objectType": "vmm.v4.ahv.config.VmDisk",
        "dataSource": {
            "reference": {
                "$objectType": "vmm.v4.ahv.config.ImageReference",
                "imageExtId": image_ext_id
            }
        }
    }
    if size_gb:
        vm_disk["diskSizeBytes"] = int(size_gb * GIB)
    if container_ext_id:
        vm_disk["storageContainer"] = {"extId": container_ext_id}
    return {
        "diskAddress": {"busType": bus_type, "index": index},
        "backingInfo": vm_disk
    }


def build_empty_disk(size_gb, bus_type="SCSI", index=1, container_ext_id=None):
    """Builds an empty data disk.

    Returns:
        disk dict.
    """
    vm_disk = {"$objectType": "vmm.v4.ahv.config.VmDisk", "diskSizeBytes": int(size_gb * GIB)}
    if container_ext_id:
        vm_disk["storageContainer"] = {"extId": container_ext_id}
    return {"diskAddress": {"busType": bus_type, "index": index}, "backingInfo": vm_disk}


def build_nic(subnet_ext_id, model="VIRTIO", connected=True, ip_address=None):
    """Builds a vm nic connected to a subnet.

    Args:
        subnet_ext_id: extId of the subnet (from get_subnet_ext_id).
        model: "VIRTIO" (default) or "E1000".
        connected: connect the nic at power on.
        ip_address: static IP to reserve for this nic (exp: "10.68.147.50").
                    Only for managed subnets (AHV IPAM): the vm gets this IP from the
                    Nutanix DHCP. The IP must be inside the subnet range and free.

    Returns:
        nic dict.
    """
    network_info = {
        "nicType": "NORMAL_NIC",
        "vlanMode": "ACCESS",
        "subnet": {"extId": subnet_ext_id}
    }
    if ip_address:
        network_info["ipv4Config"] = {
            "shouldAssignIp": True,
            "ipAddress": {"value": ip_address, "prefixLength": 32}
        }
    return {
        "backingInfo": {"model": model, "isConnected": connected},
        "networkInfo": network_info
    }


def create_vm(pc, name, cluster_ext_id, num_sockets, num_cores_per_socket, memory_gb,
              disks=None, nics=None, description=None, boot_type="LEGACY", category_ext_ids=None, wait=True):
    """Creates an AHV vm (POST /vmm/v4.0/ahv/config/vms). The vm is created powered off.

    Args:
        pc: dict returned by pc_connect.
        name: vm name.
        cluster_ext_id: extId of the cluster where the vm is created.
        num_sockets: number of vCPU sockets.
        num_cores_per_socket: cores per socket (total vCPU = sockets x cores).
        memory_gb: memory in GiB.
        disks: list from build_disk_from_image / build_empty_disk.
        nics: list from build_nic.
        description: optional description.
        boot_type: "LEGACY" (BIOS) or "UEFI" - must match how the image was built.
        category_ext_ids: optional categories to assign (exp: to get protected by a protection policy).
        wait: wait for the creation task and return the vm extId.

    Returns:
        dict with task_ext_id and vm_ext_id.
    """
    payload = {
        "name": name,
        "cluster": {"extId": cluster_ext_id},
        "numSockets": num_sockets,
        "numCoresPerSocket": num_cores_per_socket,
        "memorySizeBytes": int(memory_gb * GIB),
        "disks": disks or [],
        "nics": nics or [],
        "bootConfig": {"$objectType": f"vmm.v4.ahv.config.{'UefiBoot' if boot_type.upper() == 'UEFI' else 'LegacyBoot'}"},
    }
    if description:
        payload["description"] = description
    if category_ext_ids:
        payload["categories"] = [{"extId": ext_id} for ext_id in category_ext_ids]

    response, _ = _pc_request(pc, "POST", f"/vmm/{VMM_API_VERSION}/ahv/config/vms", payload)
    task_ext_id = (response.get("data") or {}).get("extId")
    result = {"task_ext_id": task_ext_id, "vm_ext_id": None}
    if wait and task_ext_id:
        task = wait_for_task(pc, task_ext_id)
        result["vm_ext_id"] = _created_ext_id_from_task(task, [":vm", "vms"]) or get_vm_by_name(pc, name).get("extId")
    return result


def power_on_vm(pc, vm_ext_id, wait=True):
    """Powers on a vm (POST /vms/{extId}/$actions/power-on, needs the vm ETag).

    Returns:
        task ext id.
    """
    _, etag = get_vm(pc, vm_ext_id)
    response, _ = _pc_request(pc, "POST", f"/vmm/{VMM_API_VERSION}/ahv/config/vms/{vm_ext_id}/$actions/power-on",
                              headers={"If-Match": etag} if etag else None)
    task_ext_id = (response.get("data") or {}).get("extId")
    if wait and task_ext_id:
        wait_for_task(pc, task_ext_id)
    return task_ext_id


def create_vm_from_image(pc, name, image_name, cluster_name, subnet_name, vcpus, memory_gb,
                         cores_per_socket=1, disk_size_gb=None, boot_type="LEGACY", power_on=False,
                         ip_address=None):
    """Creates a vm from an image using names only (image, cluster, subnet).

    Args:
        vcpus: total number of vCPUs (sockets = vcpus / cores_per_socket).
        disk_size_gb: optional bigger size for the OS disk.
        power_on: power on the vm once created.
        ip_address: optional static IP reserved on the nic (managed subnets / AHV IPAM only).

    Returns:
        dict with task_ext_id and vm_ext_id.
    """
    if vcpus % cores_per_socket:
        raise RuntimeError(f"vcpus ({vcpus}) must be a multiple of cores_per_socket ({cores_per_socket})")
    cluster_ext_id = get_cluster_ext_id(pc, cluster_name)
    image_ext_id = get_image_ext_id(pc, image_name)
    subnet_ext_id = get_subnet_ext_id(pc, subnet_name, cluster_ext_id)

    result = create_vm(
        pc, name, cluster_ext_id,
        num_sockets=vcpus // cores_per_socket,
        num_cores_per_socket=cores_per_socket,
        memory_gb=memory_gb,
        disks=[build_disk_from_image(image_ext_id, size_gb=disk_size_gb)],
        nics=[build_nic(subnet_ext_id, ip_address=ip_address)],
        boot_type=boot_type,
    )
    if power_on and result["vm_ext_id"]:
        power_on_vm(pc, result["vm_ext_id"])
    return result
#endregion #*VMS