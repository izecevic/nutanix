""" Nutanix Prism Central v4 data policies helper functions (protection policies).

    Same style as nutanix_move_functions.py: one session dict returned by pc_connect,
    then standalone functions that take it as first argument.

    API reference: datapolicies v4.3 (/api/datapolicies/v4.3/config/protection-policies).
    Models taken from the official Nutanix generated clients (ntnx-api-golang-clients).

    Example:
        pc = pc_connect("pc01.local", "admin", "MyPassword")
        for policy in list_protection_policies(pc):
            print(policy["name"], policy["extId"])
"""

#region #*IMPORT
import json
import time
import uuid
import requests
import urllib3
#endregion #*IMPORT


#region #*CONFIG
DATAPOLICIES_API_VERSION = "v4.3"   # protection policies
PRISM_API_VERSION = "v4.0"          # tasks / domain managers (v4.0 is available on all v4 Prism Central versions)
#endregion #*CONFIG


#region #*HELPERS
def _pc_request(pc, method, endpoint, payload=None, params=None, headers=None, timeout=None):
    """Makes a REST call to the Prism Central v4 API using an existing session.

    Args:
        pc: dict returned by pc_connect.
        method: GET, POST, PUT or DELETE.
        endpoint: api path after /api (exp: "/datapolicies/v4.3/config/protection-policies").
        payload: json payload (dict).
        params: url query parameters (dict), exp: {"$limit": 100, "$filter": "name eq 'gold'"}.
        headers: extra headers (dict), exp: {"If-Match": etag}.
        timeout: request timeout in seconds (defaults to the session timeout).

    Returns:
        (json response dict, response headers).

    Raises:
        RuntimeError if the call fails.
    """
    url = f"{pc['api_url']}{endpoint}"
    request_headers = {"Accept": "application/json", "Content-Type": "application/json"}
    if method in ("POST", "PUT", "DELETE"):
        #! v4 apis require a unique request id on every write operation (idempotency)
        request_headers["NTNX-Request-Id"] = str(uuid.uuid4())
    if headers:
        request_headers.update(headers)
    try:
        response = requests.request(method, url, headers=request_headers, json=payload, params=params,
                                    auth=pc["auth"], verify=pc["secure"], timeout=timeout or pc["timeout"])
        response.raise_for_status()
        return (response.json() if response.content else {}), response.headers
    except requests.exceptions.HTTPError as error:
        raise RuntimeError(f"{method} {endpoint} failed: {error}: {_v4_error_message(response)}") from error
    except requests.exceptions.RequestException as error:
        raise RuntimeError(f"Could not reach {url}: {error}") from error


def _v4_error_message(response):
    """Extracts the readable error message(s) from a v4 api error response.
    """
    try:
        body = response.json()
    except ValueError:
        return response.text
    error = (body.get("data") or {}).get("error") if isinstance(body.get("data"), dict) else None
    if isinstance(error, list):
        messages = [item.get("message", "") for item in error if isinstance(item, dict)]
        if any(messages):
            return "; ".join(messages)
    if isinstance(error, dict):
        return error.get("message") or json.dumps(error)
    return json.dumps(body)


def _pc_list(pc, endpoint, params=None, limit=100):
    """Retrieves all pages of a v4 list api ($page / $limit pagination).

    Returns:
        list of entities ("data" of every page).
    """
    entities, page = [], 0
    while True:
        query = dict(params or {})
        query.update({"$page": page, "$limit": limit})
        response, _ = _pc_request(pc, "GET", endpoint, params=query)
        data = response.get("data") or []
        entities.extend(data)
        total = (response.get("metadata") or {}).get("totalAvailableResults", len(entities))
        if not data or len(entities) >= total:
            return entities
        page += 1
#endregion #*HELPERS


#region #*SESSION
def pc_connect(api_server, username, password, secure=False, timeout=30):
    """Prepares a session to the Prism Central v4 api and checks the credentials.

    v4 apis use basic authentication on every call: this function only validates
    the credentials with a light api call and returns the session dict.

    Args:
        api_server: The IP or FQDN of Prism Central.
        username: The Prism Central user name.
        password: The Prism Central user password.
        secure: boolean to verify or not the certificate (True/False).
        timeout: request timeout in seconds.

    Returns:
        dict with api_url, auth, secure, timeout.

    Raises:
        RuntimeError if Prism Central cannot be reached or the credentials are wrong.
    """
    if secure is False:
        #! suppress warnings about insecure connections
        urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

    pc = {
        "api_url": f"https://{api_server}:9440/api",
        "auth": (username, password),
        "secure": secure,
        "timeout": timeout,
    }
    _pc_request(pc, "GET", f"/datapolicies/{DATAPOLICIES_API_VERSION}/config/protection-policies",
                params={"$limit": 1})
    return pc
#endregion #*SESSION


#region #*PRISM
def list_domain_managers(pc):
    """Lists the Prism Central instances (domain managers), needed for domainManagerExtId.

    Returns:
        list of domain manager dicts (extId, config.name...).
    """
    response, _ = _pc_request(pc, "GET", f"/prism/{PRISM_API_VERSION}/config/domain-managers")
    return response.get("data") or []


def get_local_domain_manager_ext_id(pc):
    """Returns the extId of the Prism Central you are connected to (first domain manager).
    """
    domain_managers = list_domain_managers(pc)
    if not domain_managers:
        raise RuntimeError("No domain manager returned by Prism Central")
    return domain_managers[0]["extId"]


def get_task(pc, task_ext_id):
    """Retrieves a Prism Central task.

    Returns:
        task dict (status, progressPercentage, entitiesAffected, errorMessages...).
    """
    response, _ = _pc_request(pc, "GET", f"/prism/{PRISM_API_VERSION}/config/tasks/{task_ext_id}")
    return response.get("data") or {}


def wait_for_task(pc, task_ext_id, poll_seconds=5, timeout_seconds=600):
    """Waits until a Prism Central task is finished.

    Returns:
        final task dict.

    Raises:
        RuntimeError if the task fails or does not finish in time.
    """
    deadline = time.time() + timeout_seconds
    while True:
        task = get_task(pc, task_ext_id)
        status = str(task.get("status", "")).upper()
        if status == "SUCCEEDED":
            return task
        if status in ("FAILED", "CANCELED", "CANCELLED", "SKIPPED"):
            errors = task.get("errorMessages") or task.get("legacyErrorMessage") or status
            raise RuntimeError(f"Task {task_ext_id} {status}: {errors}")
        if time.time() > deadline:
            raise RuntimeError(f"Task {task_ext_id} still {status} after {timeout_seconds}s")
        time.sleep(poll_seconds)
#endregion #*PRISM


#region #*PROTECTION_POLICIES
def list_protection_policies(pc, filter=None, orderby=None, select=None, limit=100): #pylint: disable=redefined-builtin
    """Lists all protection policies (handles pagination).

    Args:
        pc: dict returned by pc_connect.
        filter: OData filter, exp: "name eq 'gold-1h'".
        orderby: OData order, exp: "name".
        select: comma separated list of fields to return, exp: "name,extId".
        limit: page size (max 100).

    Returns:
        list of protection policy dicts (name, extId, replicationLocations, replicationConfigurations, categoryIds...).
    """
    params = {}
    if filter:
        params["$filter"] = filter
    if orderby:
        params["$orderby"] = orderby
    if select:
        params["$select"] = select
    return _pc_list(pc, f"/datapolicies/{DATAPOLICIES_API_VERSION}/config/protection-policies", params, limit)


def get_protection_policy(pc, ext_id):
    """Retrieves one protection policy by extId.

    Returns:
        (protection policy dict, etag) - the etag is needed later for update/delete (If-Match header).
    """
    response, headers = _pc_request(pc, "GET", f"/datapolicies/{DATAPOLICIES_API_VERSION}/config/protection-policies/{ext_id}")
    return response.get("data") or {}, headers.get("ETag")


def get_protection_policy_by_name(pc, name):
    """Finds a protection policy by its name.

    Returns:
        protection policy dict.

    Raises:
        RuntimeError if not found.
    """
    policies = list_protection_policies(pc, filter=f"name eq '{name}'")
    if not policies:
        raise RuntimeError(f"Could not find protection policy {name}")
    return policies[0]


def build_replication_location(label, domain_manager_ext_id, cluster_ext_ids=None, is_primary=False):
    """Builds one replicationLocations entry.

    Args:
        label: unique label used to reference this location in the replication configurations (exp: "site-a").
        domain_manager_ext_id: extId of the Prism Central managing this location.
        cluster_ext_ids: list of Prism Element cluster extIds. Required when both locations are on the
                         same Prism Central. Only the primary location can have several clusters.
                         None or [] = all clusters.
        is_primary: True for the primary location (exactly one location must be primary).

    Returns:
        replication location dict.
    """
    location = {
        "label": label,
        "domainManagerExtId": domain_manager_ext_id,
        "isPrimary": is_primary,
    }
    if cluster_ext_ids is not None:
        location["replicationSubLocation"] = {
            "$objectType": "datapolicies.v4.config.NutanixCluster",
            "clusterExtIds": list(cluster_ext_ids),
        }
    return location


def build_schedule(rpo_seconds, local_retention, remote_retention=None,
                   recovery_point_type="CRASH_CONSISTENT", start_time=None,
                   sync_auto_suspend_timeout_seconds=None):
    """Builds a schedule with linear retention (keep the last N recovery points).

    Args:
        rpo_seconds: recovery point objective in seconds, multiple of 60 (exp: 3600 = 1h, 0 = synchronous).
        local_retention: number of recovery points kept on the source location.
        remote_retention: number of recovery points kept on the remote location (None = local only).
        recovery_point_type: "CRASH_CONSISTENT" or "APPLICATION_CONSISTENT".
        start_time: first snapshot time for new entities, "h:m" UTC format (exp: "22h:00m"), None = immediately.
        sync_auto_suspend_timeout_seconds: synchronous replication auto suspend timeout (RPO 0 only).

    Returns:
        schedule dict.
    """
    retention = {"$objectType": "datapolicies.v4.config.LinearRetention", "local": local_retention}
    if remote_retention is not None:
        retention["remote"] = remote_retention
    schedule = {
        "recoveryPointObjectiveTimeSeconds": rpo_seconds,
        "recoveryPointType": recovery_point_type,
        "retention": retention,
    }
    if start_time:
        schedule["startTime"] = start_time
    if sync_auto_suspend_timeout_seconds is not None:
        schedule["syncReplicationAutoSuspendTimeoutSeconds"] = sync_auto_suspend_timeout_seconds
    return schedule


def build_replication_configuration(source_label, schedule, remote_label=None):
    """Builds one replicationConfigurations entry (a connection from a source to a remote location).

    Args:
        source_label: label of the location where the entities run.
        schedule: dict from build_schedule.
        remote_label: label of the location receiving the replicas (None = local snapshots only).

    Returns:
        replication configuration dict.
    """
    configuration = {"sourceLocationLabel": source_label, "schedule": schedule}
    if remote_label:
        configuration["remoteLocationLabel"] = remote_label
    return configuration


def create_protection_policy(pc, name, replication_locations, replication_configurations,
                             category_ids=None, description=None, wait=True):
    """Creates a protection policy (POST /datapolicies/v4.3/config/protection-policies).

    Args:
        pc: dict returned by pc_connect.
        name: name of the protection policy.
        replication_locations: list from build_replication_location (max 3, one primary).
        replication_configurations: list from build_replication_configuration. Specify both
                                    directions (source->target and target->source).
        category_ids: list of category extIds; VMs and volume groups with these categories get protected.
        description: optional description.
        wait: wait for the creation task to finish.

    Returns:
        dict with task_ext_id, and the protection policy extId when wait=True.

    Raises:
        RuntimeError if the creation fails.
    """
    payload = {
        "name": name,
        "replicationLocations": replication_locations,
        "replicationConfigurations": replication_configurations,
    }
    if description:
        payload["description"] = description
    if category_ids:
        payload["categoryIds"] = list(category_ids)

    response, _ = _pc_request(pc, "POST", f"/datapolicies/{DATAPOLICIES_API_VERSION}/config/protection-policies", payload)
    task_ext_id = (response.get("data") or {}).get("extId")
    result = {"task_ext_id": task_ext_id, "protection_policy_ext_id": None}

    if wait and task_ext_id:
        task = wait_for_task(pc, task_ext_id)
        for entity in task.get("entitiesAffected") or []:
            if "protection" in str(entity.get("rel", "")).lower():
                result["protection_policy_ext_id"] = entity.get("extId")
                break
        if not result["protection_policy_ext_id"]:
            result["protection_policy_ext_id"] = get_protection_policy_by_name(pc, name).get("extId")
    return result


def create_two_site_protection_policy(pc, name, primary_domain_manager_ext_id, remote_domain_manager_ext_id,
                                      rpo_seconds, local_retention, remote_retention, category_ids,
                                      primary_cluster_ext_ids=None, remote_cluster_ext_ids=None,
                                      recovery_point_type="CRASH_CONSISTENT", description=None):
    """Creates the most common policy: 2 sites, same RPO and retention in both directions.

    For replication between 2 clusters of the same Prism Central, use the same domain manager
    extId for both sites and specify primary_cluster_ext_ids and remote_cluster_ext_ids.

    Returns:
        dict with task_ext_id and protection_policy_ext_id.
    """
    locations = [
        build_replication_location("primary", primary_domain_manager_ext_id, primary_cluster_ext_ids, is_primary=True),
        build_replication_location("remote", remote_domain_manager_ext_id, remote_cluster_ext_ids),
    ]
    schedule = build_schedule(rpo_seconds, local_retention, remote_retention, recovery_point_type)
    configurations = [
        build_replication_configuration("primary", schedule, "remote"),
        build_replication_configuration("remote", schedule, "primary"),
    ]
    return create_protection_policy(pc, name, locations, configurations, category_ids, description)
#endregion #*PROTECTION_POLICIES


#region #*RECOVERY_PLANS
def _created_ext_id_from_task(task, rel_keywords):
    """Returns the extId of the entity created by a task (entitiesAffected), or None.

    Args:
        task: task dict from wait_for_task.
        rel_keywords: list of keywords matching the entity "rel" (exp: ["recovery-plan", "recovery_plan"]).
    """
    for entity in task.get("entitiesAffected") or []:
        rel = str(entity.get("rel", "")).lower()
        if any(keyword in rel for keyword in rel_keywords):
            return entity.get("extId")
    return None


def _post_and_wait(pc, endpoint, payload, rel_keywords, wait=True):
    """POSTs a creation payload, then optionally waits for the task and returns the created extId.

    Returns:
        dict with task_ext_id and ext_id (None if not waited or not found in the task).
    """
    response, _ = _pc_request(pc, "POST", endpoint, payload)
    task_ext_id = (response.get("data") or {}).get("extId")
    result = {"task_ext_id": task_ext_id, "ext_id": None}
    if wait and task_ext_id:
        task = wait_for_task(pc, task_ext_id)
        result["ext_id"] = _created_ext_id_from_task(task, rel_keywords)
    return result


def list_recovery_plans(pc, filter=None, orderby=None, select=None, limit=100): #pylint: disable=redefined-builtin
    """Lists all recovery plans (handles pagination).

    Args:
        pc: dict returned by pc_connect.
        filter: OData filter, exp: "name eq 'rp-production'".
        orderby: OData order, exp: "name".
        select: comma separated list of fields to return.
        limit: page size (max 100).

    Returns:
        list of recovery plan dicts (name, extId, primaryLocation, recoveryLocation...).
    """
    params = {}
    if filter:
        params["$filter"] = filter
    if orderby:
        params["$orderby"] = orderby
    if select:
        params["$select"] = select
    return _pc_list(pc, f"/datapolicies/{DATAPOLICIES_API_VERSION}/config/recovery-plans", params, limit)


def get_recovery_plan(pc, ext_id):
    """Retrieves one recovery plan by extId.

    Returns:
        (recovery plan dict, etag) - the etag is needed for update/delete (If-Match header).
    """
    response, headers = _pc_request(pc, "GET", f"/datapolicies/{DATAPOLICIES_API_VERSION}/config/recovery-plans/{ext_id}")
    return response.get("data") or {}, headers.get("ETag")


def get_recovery_plan_by_name(pc, name):
    """Finds a recovery plan by its name.

    Raises:
        RuntimeError if not found.
    """
    plans = list_recovery_plans(pc, filter=f"name eq '{name}'")
    if not plans:
        raise RuntimeError(f"Could not find recovery plan {name}")
    return plans[0]


def build_dr_location(domain_manager_ext_id, cluster_ext_ids=None):
    """Builds a primaryLocation / recoveryLocation block for a recovery plan.

    Args:
        domain_manager_ext_id: extId of the Prism Central managing the location.
        cluster_ext_ids: list of cluster extIds (needed when both locations are on the same Prism Central).

    Returns:
        location dict.
    """
    location = {"domainManagerExtId": domain_manager_ext_id}
    if cluster_ext_ids:
        location["clusters"] = [{"extId": cluster_ext_id} for cluster_ext_id in cluster_ext_ids]
    return location


def create_recovery_plan(pc, name, primary_location, recovery_location, description=None, wait=True):
    """Creates an empty recovery plan (POST /datapolicies/v4.3/config/recovery-plans).

    Stages (what to recover, in which order) and network mappings are added afterwards
    with create_recovery_stage and create_network_mapping.

    Args:
        pc: dict returned by pc_connect.
        name: name of the recovery plan.
        primary_location: dict from build_dr_location (where the vms run today).
        recovery_location: dict from build_dr_location (where they are recovered).
        description: optional description.
        wait: wait for the creation task and return the recovery plan extId.

    Returns:
        dict with task_ext_id and recovery_plan_ext_id.
    """
    payload = {"name": name, "primaryLocation": primary_location, "recoveryLocation": recovery_location}
    if description:
        payload["description"] = description
    result = _post_and_wait(pc, f"/datapolicies/{DATAPOLICIES_API_VERSION}/config/recovery-plans",
                            payload, ["recovery-plan", "recovery_plan", "recoveryplan"], wait)
    if wait and not result["ext_id"]:
        result["ext_id"] = get_recovery_plan_by_name(pc, name).get("extId")
    return {"task_ext_id": result["task_ext_id"], "recovery_plan_ext_id": result["ext_id"]}


def list_recovery_stages(pc, recovery_plan_ext_id):
    """Lists the stages of a recovery plan.

    Returns:
        list of stage dicts (extId, priority, entityType, categoryExtIds, entities, postActions).
    """
    return _pc_list(pc, f"/datapolicies/{DATAPOLICIES_API_VERSION}/config/recovery-plans/{recovery_plan_ext_id}/stages")


def create_recovery_stage(pc, recovery_plan_ext_id, category_ext_ids=None, vm_ext_ids=None,
                          entity_type="VM", priority=None, delay_secs=None, wait=True):
    """Adds a stage to a recovery plan: the entities recovered together, then an optional delay.

    Args:
        pc: dict returned by pc_connect.
        recovery_plan_ext_id: extId of the recovery plan.
        category_ext_ids: list of category extIds (all vms with these categories are recovered).
        vm_ext_ids: list of vm (or volume group) extIds to recover explicitly.
        entity_type: "VM" or "VOLUME_GROUP".
        priority: order of the stage (1 = recovered first).
        delay_secs: wait time after this stage before starting the next one.
        wait: wait for the creation task.

    Returns:
        dict with task_ext_id and stage_ext_id.
    """
    if not category_ext_ids and not vm_ext_ids:
        raise RuntimeError("A recovery stage needs category_ext_ids and/or vm_ext_ids")
    payload = {"entityType": entity_type}
    if category_ext_ids:
        payload["categoryExtIds"] = list(category_ext_ids)
    if vm_ext_ids:
        payload["entities"] = [{"extId": ext_id} for ext_id in vm_ext_ids]
    if priority is not None:
        payload["priority"] = priority
    if delay_secs:
        payload["postActions"] = [{
            "config": {"$objectType": "datapolicies.v4.config.DelayAction", "delaySecs": delay_secs}
        }]
    result = _post_and_wait(pc, f"/datapolicies/{DATAPOLICIES_API_VERSION}/config/recovery-plans/{recovery_plan_ext_id}/stages",
                            payload, ["stage"], wait)
    return {"task_ext_id": result["task_ext_id"], "stage_ext_id": result["ext_id"]}


def list_network_mappings(pc, recovery_plan_ext_id):
    """Lists the network mappings of a recovery plan.

    Returns:
        list of network mapping dicts (extId, primaryNetwork, recoveryNetwork, test networks).
    """
    return _pc_list(pc, f"/datapolicies/{DATAPOLICIES_API_VERSION}/config/recovery-plans/{recovery_plan_ext_id}/network-mappings")


def build_network_config(subnet_ext_id=None, subnet_name=None, vpc_ext_id=None):
    """Builds a network block (primaryNetwork, recoveryNetwork or test networks) of a network mapping.

    Args:
        subnet_ext_id: subnet extId (preferred).
        subnet_name: subnet name (alternative, exp: for a remote Prism Central).
        vpc_ext_id: VPC extId for overlay subnets.

    Returns:
        network config dict.
    """
    if not subnet_ext_id and not subnet_name:
        raise RuntimeError("A network config needs subnet_ext_id or subnet_name")
    network = {}
    if subnet_ext_id:
        network["subnetExtId"] = subnet_ext_id
    if subnet_name:
        network["subnetName"] = subnet_name
    if vpc_ext_id:
        network["vpc"] = {"extId": vpc_ext_id}
    return network


def create_network_mapping(pc, recovery_plan_ext_id, primary_network, recovery_network,
                           primary_test_network=None, recovery_test_network=None, wait=True):
    """Adds a network mapping to a recovery plan (which subnet each vm lands on after failover).

    Args:
        pc: dict returned by pc_connect.
        recovery_plan_ext_id: extId of the recovery plan.
        primary_network: dict from build_network_config (subnet at the primary location).
        recovery_network: dict from build_network_config (subnet at the recovery location).
        primary_test_network / recovery_test_network: optional subnets used for test failover.
        wait: wait for the creation task.

    Returns:
        dict with task_ext_id and network_mapping_ext_id.
    """
    payload = {"primaryNetwork": primary_network, "recoveryNetwork": recovery_network}
    if primary_test_network:
        payload["primaryTestNetwork"] = primary_test_network
    if recovery_test_network:
        payload["recoveryTestNetwork"] = recovery_test_network
    result = _post_and_wait(pc, f"/datapolicies/{DATAPOLICIES_API_VERSION}/config/recovery-plans/{recovery_plan_ext_id}/network-mappings",
                            payload, ["network-mapping", "network_mapping", "networkmapping"], wait)
    return {"task_ext_id": result["task_ext_id"], "network_mapping_ext_id": result["ext_id"]}
#endregion #*RECOVERY_PLANS


#region #*LOOKUPS
def get_category_ext_id(pc, key, value):
    """Returns the extId of a category key:value (prism v4 categories api).

    Raises:
        RuntimeError if not found.
    """
    categories = _pc_list(pc, f"/prism/{PRISM_API_VERSION}/config/categories",
                          params={"$filter": f"key eq '{key}' and value eq '{value}'"})
    if not categories:
        raise RuntimeError(f"Could not find category {key}:{value}")
    return categories[0]["extId"]


def get_cluster_ext_id(pc, cluster_name):
    """Returns the extId of a Prism Element cluster from its name (clustermgmt v4 api).

    Raises:
        RuntimeError if not found.
    """
    clusters = _pc_list(pc, "/clustermgmt/v4.0/config/clusters",
                        params={"$filter": f"name eq '{cluster_name}'"})
    if not clusters:
        raise RuntimeError(f"Could not find cluster {cluster_name}")
    return clusters[0]["extId"]


def get_subnet_ext_id(pc, subnet_name, cluster_ext_id=None):
    """Returns the extId of a subnet from its name (networking v4 api).

    Subnet names are not always unique: when cluster_ext_id is given, the subnet
    attached to that cluster is preferred.

    Raises:
        RuntimeError if not found.
    """
    subnets = _pc_list(pc, "/networking/v4.0/config/subnets",
                       params={"$filter": f"name eq '{subnet_name}'"})
    if not subnets:
        raise RuntimeError(f"Could not find subnet {subnet_name}")
    if cluster_ext_id:
        for subnet in subnets:
            if subnet.get("clusterReference") == cluster_ext_id:
                return subnet["extId"]
    if len(subnets) > 1:
        print(f"WARNING: {len(subnets)} subnets named {subnet_name}, using the first one")
    return subnets[0]["extId"]
#endregion #*LOOKUPS