""" Nutanix Move API v2 helper functions.

    Standalone functions extracted from python/move/migrate_vm.py (Stephane Bourdeaud).
    Every function after move_connect takes the "move" dict returned by move_connect.

    Example:
        move = move_connect("move01.local", "nutanix", "MyPassword")
        providers = move_list_providers(move)
        ...
        move_disconnect(move)
"""

#region #*IMPORT
import time
import requests
import urllib3
#endregion #*IMPORT


#region #*HELPERS
def _move_post(move, endpoint, payload=None, params=None, timeout=None):
    """Makes a POST call to the Move v2 API using an existing session.

    Args:
        move: dict returned by move_connect.
        endpoint: api endpoint after /move/v2 (exp: "/plans/list").
        payload: json payload (dict).
        params: url query parameters (dict).
        timeout: request timeout in seconds (defaults to the session timeout).

    Returns:
        json response (dict).

    Raises:
        RuntimeError if the call fails.
    """
    url = f"{move['move_url']}{endpoint}"
    try:
        response = requests.post(url, headers=move["headers"], json=payload, params=params,
                                 verify=move["secure"], timeout=timeout or move["timeout"])
        response.raise_for_status()
        return response.json() if response.content else {}
    except requests.exceptions.HTTPError as error:
        try:
            body = response.json()
            message = body.get("Message") or body.get("message") or response.text
        except ValueError:
            message = response.text
        raise RuntimeError(f"{endpoint} failed: {error}: {message}") from error
    except requests.exceptions.RequestException as error:
        raise RuntimeError(f"Could not reach {url}: {error}") from error
#endregion #*HELPERS


#region #*SESSION
def move_connect(api_server, username, password, secure=False, timeout=30):
    """Logs in to the Nutanix Move API (migrate_vm.py lines 76-100).

    Args:
        api_server: The IP or FQDN of the Move instance.
        username: The Move user name.
        password: The Move user password.
        secure: boolean to verify or not the Move certificate (True/False).
        timeout: request timeout in seconds.

    Returns:
        dict with move_url, token, headers (Bearer token), secure, timeout.

    Raises:
        RuntimeError if the login fails.
    """
    if secure is False:
        #! suppress warnings about insecure connections
        urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

    move = {
        "move_url": f"https://{api_server}/move/v2",
        "token": None,
        "headers": {"Accept": "application/json", "Content-Type": "application/json"},
        "secure": secure,
        "timeout": timeout,
    }
    payload = {"Spec": {"username": username, "password": password}}
    response = _move_post(move, "/users/login", payload)
    try:
        token = response["Status"]["Token"]
    except (KeyError, TypeError) as error:
        raise RuntimeError(f"Unexpected login response from Move {api_server}") from error

    move["token"] = token
    move["headers"] = {**move["headers"], "Authorization": f"Bearer {token}"}
    return move


def move_disconnect(move):
    """Revokes the session token (migrate_vm.py lines 439-456).

    Args:
        move: dict returned by move_connect.

    Returns:
        json response (dict).
    """
    return _move_post(move, "/token/revoke", {"Spec": {"Token": move["token"]}})
def move_change_password(move, username, old_password, new_password):
    """Changes the password of a Move user, exp: the default one after deployment
    (POST /move/v2/changepassword, Local Provider section of the Move API).

    Move returns a new access token: the session is updated with it, so the
    same "move" dict keeps working after the change.

    Args:
        move: dict returned by move_connect (logged in with the old password).
        username: Move user name (exp: "nutanix").
        old_password: current password.
        new_password: new password.

    Returns:
        json response (dict).

    Raises:
        RuntimeError if the change fails (exp: wrong old password, password policy).
    """
    payload = {
        "Spec": {
            "UserName": username,
            "OldPassword": old_password,
            "NewPassword": new_password
        }
    }
    response = _move_post(move, "/changepassword", payload)
    token = (response.get("Status") or {}).get("AccessToken")
    if token:
        move["token"] = token
        move["headers"] = {**move["headers"], "Authorization": f"Bearer {token}"}
    return response


def move_reset_default_password(api_server, username, default_password, new_password, secure=False):
    """Logs in with the default password, sets a new one, and returns a session using it.

    Returns:
        dict returned by move_connect, logged in with the new password.
    """
    move = move_connect(api_server, username, default_password, secure)
    move_change_password(move, username, default_password, new_password)
    move_disconnect(move)
    return move_connect(api_server, username, new_password, secure)
#endregion #*SESSION


#region #*PROVIDERS
def move_list_providers(move):
    """Lists all providers (source and target environments) (migrate_vm.py lines 104-115).

    Args:
        move: dict returned by move_connect.

    Returns:
        list of provider Spec dicts (Name, UUID, TypeDescription, Version, AOSProperties...).
    """
    response = _move_post(move, "/providers/list", {"EntityType": "VM"})
    return [provider["Spec"] for provider in response.get("Entities", [])]


def move_get_provider(move, name, providers=None):
    """Returns the provider matching a name (migrate_vm.py lines 116-121).

    Args:
        move: dict returned by move_connect.
        name: provider name as shown in Move (exp: "vc01").
        providers: optional list from move_list_providers (avoids a new api call).

    Returns:
        provider Spec dict.

    Raises:
        RuntimeError if the provider is not found.
    """
    providers = providers if providers is not None else move_list_providers(move)
    try:
        return next(provider for provider in providers if provider["Name"] == name)
    except StopIteration as error:
        raise RuntimeError(f"Could not find provider {name}") from error


def move_get_provider_clusters(provider):
    """Returns the list of clusters of a Nutanix provider, whatever its type.

    Prism Element providers (AOS_AHV_PE) expose them in AOSProperties.Clusters,
    Prism Central providers (AOS_PC) in AOSPCProperties.InventorySpec.Inventory.Clusters.

    Args:
        provider: provider Spec dict (from move_get_provider).

    Returns:
        list of cluster dicts (Name, UUID, Containers, Networks...).
    """
    clusters = ((provider.get("AOSProperties") or {}).get("Clusters")) or []
    inventory = (((provider.get("AOSPCProperties") or {}).get("InventorySpec") or {}).get("Inventory")) or {}
    return clusters + (inventory.get("Clusters") or [])


def move_get_target_ids(target_provider, cluster, storage_container, network):
    """Finds the target cluster, storage container and network uuids (migrate_vm.py lines 123-138).

    Args:
        target_provider: target provider Spec dict (from move_get_provider).
        cluster: target cluster name.
        storage_container: target storage container name.
        network: target network name.

    Returns:
        dict with cluster_uuid, storage_container_uuid, network_uuid.

    Raises:
        RuntimeError if one of them is not found.
    """
    try:
        cluster_configuration = next(c for c in move_get_provider_clusters(target_provider) if c["Name"] == cluster)
    except StopIteration as error:
        raise RuntimeError(f"Could not find cluster {cluster} in target provider {target_provider['Name']}") from error
    try:
        storage_container_uuid = next(c["UUID"] for c in cluster_configuration["Containers"] if c["Name"] == storage_container)
    except StopIteration as error:
        raise RuntimeError(f"Could not find storage container {storage_container} on cluster {cluster}") from error
    try:
        network_uuid = next(n["UUID"] for n in cluster_configuration["Networks"] if n["Name"] == network)
    except StopIteration as error:
        raise RuntimeError(f"Could not find network {network} on cluster {cluster}") from error

    return {
        "cluster_uuid": cluster_configuration["UUID"],
        "storage_container_uuid": storage_container_uuid,
        "network_uuid": network_uuid,
    }
#* provider type -> name of the access info block in Spec
MOVE_PROVIDER_ACCESS_INFO = {
    "VMWARE_ESXI_VCENTER": "ESXAccessInfo",
    "AOS_PC": "AOSAccessInfo",
    "AOS_AHV_PE": "AOSAccessInfo",
    "HYPERV": "HyperVAccessInfo",
    "AWS_EC2": "AWSAccessInfo",
    "AZURE_VMS": "AzureAccessInfo",
}


def move_add_provider(move, name, provider_type, access_info, wait=True, timeout_seconds=300):
    """Adds a provider (source and/or target environment) to Move (POST /move/v2/providers).

    Args:
        move: dict returned by move_connect.
        name: display name of the provider in Move.
        provider_type: provider type, exp: "VMWARE_ESXI_VCENTER", "AOS_PC", "AOS_AHV_PE",
                       "HYPERV", "AWS_EC2", "AZURE_VMS".
        access_info: credentials block for this provider type:
            vCenter / ESXi, Nutanix PC / PE, Hyper-V:
                {"IPorFQDN": "vc01.local", "Username": "administrator@vsphere.local", "Password": "..."}
            AWS:   {"AccessKey": "...", "SecretKey": "..."}
            Azure: {"ClientID": "...", "ClientSecret": "...", "SubscriptionID": "...", "TenantID": "..."}
        wait: wait until the provider shows up in the provider list (inventory done).
        timeout_seconds: max time to wait.

    Returns:
        dict with provider_uuid, task_uuid and the full api response.

    Raises:
        RuntimeError if the provider type is unknown or the creation fails.
    """
    access_block = MOVE_PROVIDER_ACCESS_INFO.get(provider_type)
    if not access_block:
        raise RuntimeError(f"Unknown provider type {provider_type}, use one of {list(MOVE_PROVIDER_ACCESS_INFO)}")

    payload = {
        "Spec": {
            "Name": name,
            "Type": provider_type,
            access_block: access_info
        }
    }
    response = _move_post(move, "/providers", payload, timeout=timeout_seconds)
    provider_uuid = (response.get("MetaData") or {}).get("UUID") or (response.get("Spec") or {}).get("UUID")
    result = {"provider_uuid": provider_uuid, "task_uuid": response.get("TaskUuid"), "response": response}

    if wait:
        deadline = time.time() + timeout_seconds
        while time.time() < deadline:
            provider = next((p for p in move_list_providers(move)
                             if p.get("UUID") == provider_uuid or p.get("Name") == name), None)
            if provider:
                result["provider_uuid"] = provider["UUID"]
                return result
            time.sleep(10)
        raise RuntimeError(f"Provider {name} was not listed after {timeout_seconds}s")
    return result


def move_add_vcenter_provider(move, name, vcenter, username, password, wait=True):
    """Adds a vCenter as a source provider.
    """
    return move_add_provider(move, name, "VMWARE_ESXI_VCENTER",
                             {"IPorFQDN": vcenter, "Username": username, "Password": password}, wait)


def move_add_nutanix_provider(move, name, prism, username, password, prism_central=True, wait=True):
    """Adds a Nutanix Prism Central (default) or Prism Element as a source/target provider.
    """
    provider_type = "AOS_PC" if prism_central else "AOS_AHV_PE"
    return move_add_provider(move, name, provider_type,
                             {"IPorFQDN": prism, "Username": username, "Password": password}, wait)
#endregion #*PROVIDERS


#region #*WORKLOADS
def move_list_workloads(move, provider_uuid, refresh=True):
    """Lists all vms of a source provider (migrate_vm.py lines 148-163).

    Args:
        move: dict returned by move_connect.
        provider_uuid: uuid of the source provider.
        refresh: force an inventory refresh on the source (slower but up to date).

    Returns:
        list of workload dicts (VMName, VMUuid, VmID, PowerState, ClusterName, OSType, Networks...).
    """
    payload = {"RefreshInventory": refresh, "ShowVMs": "all"}
    response = _move_post(move, f"/providers/{provider_uuid}/workloads/list", payload, timeout=300)
    return response.get("Entities", [])


def move_get_workload(move, provider_uuid, vm_name, workloads=None):
    """Finds a vm in the source inventory (migrate_vm.py lines 166-183).

    Args:
        move: dict returned by move_connect.
        provider_uuid: uuid of the source provider.
        vm_name: name of the vm.
        workloads: optional list from move_list_workloads (avoids a new api call).

    Returns:
        dict with vm_uuid, vm_id, network_id (first vNIC) and the full workload.

    Raises:
        RuntimeError if the vm is not found or has no network.
    """
    workloads = workloads if workloads is not None else move_list_workloads(move, provider_uuid)
    try:
        vm = next(w for w in workloads if w["VMName"] == vm_name)
    except StopIteration as error:
        raise RuntimeError(f"Could not find virtual machine {vm_name} in source inventory") from error
    if not vm.get("Networks"):
        raise RuntimeError(f"Virtual machine {vm_name} does not appear to be connected to any network")

    return {
        "vm_uuid": vm["VMUuid"],
        "vm_id": vm["VmID"],
        "network_id": vm["Networks"][0]["ID"],
        "workload": vm,
    }
#endregion #*WORKLOADS


#region #*PLANS
def move_get_source_cluster_uuid(source_provider, workload=None, cluster_name=None):
    """Finds the source cluster uuid required by recent Move versions in SourceInfo.

    Looks first in the workload (from move_get_workload / move_list_workloads),
    then in the source provider clusters list (AOS sources: AOSProperties.Clusters).

    Args:
        source_provider: source provider Spec dict (from move_get_provider).
        workload: optional source vm workload dict.
        cluster_name: optional source cluster name (defaults to the vm's ClusterName).

    Returns:
        source cluster uuid string.

    Raises:
        RuntimeError if it cannot be found (dump the provider and workload to see where it is).
    """
    if workload:
        for key in ("ClusterUUID", "ClusterUuid", "ClusterID"):
            if workload.get(key):
                return workload[key]
        cluster_name = cluster_name or workload.get("ClusterName")
    clusters = move_get_provider_clusters(source_provider)
    for cluster in clusters:
        if cluster.get("Name") == cluster_name:
            return cluster["UUID"]
    if not cluster_name and len(clusters) == 1:
        return clusters[0]["UUID"]
    raise RuntimeError(f"Could not find source cluster uuid for cluster {cluster_name} in provider {source_provider.get('Name')}")


def move_create_plan(move, plan_name, source_provider_uuid, target_provider_uuid, cluster_uuid,
                     storage_container_uuid, vm_uuid, source_network_id, target_network_uuid,
                     guest_prep_mode="auto", install_ngt=True, schedule_epoch=0,
                     source_cluster_uuid=None, vm_id=None):
    """Creates a single-vm migration plan (migrate_vm.py lines 186-269).

    Args:
        move: dict returned by move_connect.
        plan_name: name of the migration plan.
        source_provider_uuid / target_provider_uuid: provider uuids.
        cluster_uuid / storage_container_uuid: target uuids (from move_get_target_ids).
        vm_uuid: source vm uuid (from move_get_workload).
        source_network_id: source network id (from move_get_workload).
        target_network_uuid: target network uuid (from move_get_target_ids).
        guest_prep_mode: "auto" or "manual".
        install_ngt: install Nutanix Guest Tools on the migrated vm.
        schedule_epoch: start time as epoch seconds (0 = start when the plan is started).
        source_cluster_uuid: source cluster uuid (required by recent Move versions,
                             see move_get_source_cluster_uuid).
        vm_id: source vm id (VmID from move_get_workload, exp: "vm-1234" for vCenter).

    Returns:
        dict with plan_uuid and plan_name.
    """
    source_info = {"ProviderUUID": source_provider_uuid}
    if source_cluster_uuid:
        source_info["AOSProviderAttrs"] = {"ClusterUUID": source_cluster_uuid}
    vm_reference = {"UUID": vm_uuid}
    if vm_id:
        vm_reference["VMID"] = vm_id
    payload = {
        "Spec": {
            "Name": plan_name,
            "NetworkMappings": [
                {"SourceNetworkID": source_network_id, "TargetNetworkID": target_network_uuid}
            ],
            "Settings": {
                "Bandwidth": None,
                "GuestPrepMode": guest_prep_mode,
                "NicConfigMode": "retain",
                "Schedule": {
                    "RWEndTimeAtEpochSec": 0,
                    "RWStartTimeAtEpochSec": 0,
                    "ScheduleAtEpochSec": schedule_epoch
                },
                "SkipIPRetentionUI": False,
                "SkipUninstallGuestToolsUI": False,
                "VMTimeZone": "UTC"
            },
            "SourceInfo": source_info,
            "TargetInfo": {
                "AOSProviderAttrs": {
                    "ClusterUUID": cluster_uuid,
                    "ContainerUUID": storage_container_uuid
                },
                "ProviderUUID": target_provider_uuid
            },
            "Workload": {
                "Type": "VM",
                "VMs": [
                    {
                        "AllowUVMOps": True,
                        "DiskConfig": {"AddCdrom": True},
                        "EnableMemoryOvercommit": False,
                        "GuestPrepMode": guest_prep_mode,
                        "InstallNGT": install_ngt,
                        "RetainMacAddress": True,
                        "RetainUserData": True,
                        "SkipCdrom": False,
                        "SkipIPRetention": False,
                        "TimeZone": "UTC",
                        "UninstallGuestTools": True,
                        "VMCustomizeType": "replicate",
                        "VMPriority": "High",
                        "VMReference": vm_reference
                    }
                ]
            }
        },
        "Type": "VM"
    }
    response = _move_post(move, "/plans", payload)
    return {"plan_uuid": response["MetaData"]["UUID"], "plan_name": response["Spec"]["Name"]}


def move_prepare_plan(move, plan_uuid, vm_uuid, os_username, os_password, guest_prep_mode="auto"):
    """Prepares the vm of a migration plan using guest OS credentials (migrate_vm.py lines 272-316).

    Args:
        move: dict returned by move_connect.
        plan_uuid: uuid of the migration plan.
        vm_uuid: source vm uuid.
        os_username / os_password: guest OS credentials.
        guest_prep_mode: "auto" or "manual".

    Returns:
        list of failure messages (empty if preparation succeeded).
    """
    payload = {
        "Spec": {
            "CommonCredentials": {
                "LinuxPassword": "",
                "LinuxUserName": "",
                "WindowsPassword": "",
                "WindowsUserName": "",
                "PemFile": ""
            },
            "Region": "",
            "VMs": [
                {
                    "UserName": os_username,
                    "Password": os_password,
                    "UUID": vm_uuid,
                    "GuestPrepMode": guest_prep_mode
                }
            ]
        }
    }
    response = _move_post(move, f"/plans/{plan_uuid}/prepare", payload, timeout=300)
    failed = ((response.get("Status") or {}).get("Result") or {}).get("Failed") or []
    return [f"{item.get('Status')}: {item.get('Message')}" for item in failed]


def move_start_plan(move, plan_uuid):
    """Starts a migration plan (migrate_vm.py lines 319-341).

    Args:
        move: dict returned by move_connect.
        plan_uuid: uuid of the migration plan.

    Returns:
        json response (dict).
    """
    return _move_post(move, f"/plans/{plan_uuid}/start", {"Spec": {"Time": 120}})


def move_cancel_plan(move, plan_uuid):
    """Cancels a scheduled or ongoing migration plan (POST /plans/{id}/cancel, no body).

    Args:
        move: dict returned by move_connect.
        plan_uuid: uuid of the migration plan.

    Returns:
        json response (dict).
    """
    return _move_post(move, f"/plans/{plan_uuid}/cancel")


def move_suspend_plan(move, plan_uuid):
    """Suspends a migration plan (POST /plans/{id}/suspend, no body).
    """
    return _move_post(move, f"/plans/{plan_uuid}/suspend")


def move_resume_plan(move, plan_uuid):
    """Resumes a suspended migration plan (POST /plans/{id}/resume, no body).
    """
    return _move_post(move, f"/plans/{plan_uuid}/resume")


def move_list_plans(move):
    """Lists all migration plans with vm details (migrate_vm.py lines 343-364).

    Args:
        move: dict returned by move_connect.

    Returns:
        list of plan dicts (MetaData contains Name, UUID, NumVMs, VMStatus, VMStateCounts...).
    """
    response = _move_post(move, "/plans/list", {"spec": {"IncludeVMDetails": True}},
                          params={"IncludeEntityDetails": "True"})
    return response.get("Entities", [])


def move_get_plan(move, plan_name, plans=None):
    """Finds a migration plan by name (migrate_vm.py lines 367-371).

    Args:
        move: dict returned by move_connect.
        plan_name: name of the migration plan.
        plans: optional list from move_list_plans (avoids a new api call).

    Returns:
        plan MetaData dict.

    Raises:
        RuntimeError if the plan is not found.
    """
    plans = plans if plans is not None else move_list_plans(move)
    try:
        return next(plan["MetaData"] for plan in plans if plan["MetaData"]["Name"] == plan_name)
    except StopIteration as error:
        raise RuntimeError(f"Could not find migration plan {plan_name}") from error
#endregion #*PLANS


#region #*ACTIONS
def move_workload_action(move, plan_uuid, workload_uuid, action="cutover"):
    """Triggers an action on one vm of a migration plan (migrate_vm.py lines 384-397).

    Args:
        move: dict returned by move_connect.
        plan_uuid: uuid of the migration plan.
        workload_uuid: uuid of the vm inside the plan (VMStatus[].UUID).
        action: action name (the script uses "cutover").

    Returns:
        json response (dict).
    """
    return _move_post(move, f"/plans/{plan_uuid}/workloads/{workload_uuid}/action",
                      {"spec": {"Action": action}})


def move_cutover_plan(move, plan_name):
    """Cuts over every vm that is ready in a migration plan (migrate_vm.py lines 366-400).

    Args:
        move: dict returned by move_connect.
        plan_name: name of the migration plan.

    Returns:
        dict with cutover (list of vm names cut over) and skipped (vm names not ready).

    Raises:
        RuntimeError if the plan is not found or no vm is ready.
    """
    plan = move_get_plan(move, plan_name)
    if "ReadyToCutover" not in plan.get("VMStateCounts", {}):
        raise RuntimeError(f"Migration plan {plan_name} is not ready to cutover")

    result = {"cutover": [], "skipped": []}
    for workload in plan.get("VMStatus", []):
        if "CUTOVER" not in workload.get("Actions", []):
            result["skipped"].append(workload["Name"])
            continue
        move_workload_action(move, plan["UUID"], workload["UUID"], "cutover")
        result["cutover"].append(workload["Name"])
    return result


def move_get_plans_report(move):
    """Collects the status of every vm in every migration plan (migrate_vm.py lines 401-426).

    Args:
        move: dict returned by move_connect.

    Returns:
        list of dicts (one per vm), ready for pandas.DataFrame(...).
    """
    rows = []
    for plan in move_list_plans(move):
        metadata = plan["MetaData"]
        for workload in metadata.get("VMStatus", []):
            rows.append({
                "vm_name": workload["Name"],
                "progress_percentage": workload.get("ProgressPercentage"),
                "eta_seconds": workload.get("ETAInSecs"),
                "state": workload.get("StateString"),
                "plan": metadata["Name"],
                "source": metadata.get("SourceInfo", {}).get("Name"),
                "target": metadata.get("TargetInfo", {}).get("Name"),
                "target_cluster": metadata.get("TargetInfo", {}).get("Cluster", {}).get("Name"),
                "total_bytes": workload.get("TotalDataSizeInBytes"),
                "copied_bytes": workload.get("CopiedDataSizeInBytes"),
                "migrated_bytes": workload.get("MigratedDataSizeInBytes"),
                "vm_console_link": workload.get("VmConsoleLink"),
                "vm_link": workload.get("VmLink"),
            })
    return rows
#endregion #*ACTIONS


#region #*EXAMPLE
def migrate_vm(api_server, username, password, source, target, vm, cluster, network,
               storage_container, os_username, os_password, secure=False):
    """End-to-end example: same flow as the "plan" action of migrate_vm.py, built from the functions above.

    Returns:
        dict with plan_uuid and plan_name.
    """
    move = move_connect(api_server, username, password, secure)
    try:
        providers = move_list_providers(move)
        source_provider = move_get_provider(move, source, providers)
        target_provider = move_get_provider(move, target, providers)
        target_ids = move_get_target_ids(target_provider, cluster, storage_container, network)
        vm_info = move_get_workload(move, source_provider["UUID"], vm)
        source_cluster_uuid = move_get_source_cluster_uuid(source_provider, vm_info["workload"])

        plan = move_create_plan(move, vm, source_provider["UUID"], target_provider["UUID"],
                                target_ids["cluster_uuid"], target_ids["storage_container_uuid"],
                                vm_info["vm_uuid"], vm_info["network_id"], target_ids["network_uuid"],
                                source_cluster_uuid=source_cluster_uuid, vm_id=vm_info["vm_id"])
        failures = move_prepare_plan(move, plan["plan_uuid"], vm_info["vm_uuid"], os_username, os_password)
        if failures:
            raise RuntimeError(f"Failed to prepare plan {plan['plan_name']}: {failures}")
        move_start_plan(move, plan["plan_uuid"])
        return plan
    finally:
        move_disconnect(move)
#endregion #*EXAMPLE