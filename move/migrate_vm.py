""" creates a Nutanix Move migration plan for a single VM.

    Find the VM in the source inventory, create a plan named <prefix><vm name>,
    and optionally prepare and start it.

    Examples:
        # plan created only
        python migrate_vm.py -m 10.68.40.42 -u nutanix \
            --source "pc-blanchefleur - workload consultants 2_vm" --target <target provider name> \
            --cluster <target cluster> --container <target container> --network <target subnet> \
            --vm web01

        # plan prepared and started
        python migrate_vm.py -m 10.68.40.42 -u nutanix --source vc01 --target pc01 \
            --cluster ahv01 --container default --network vlan-147 \
            --vm web01 --start --os-username administrator
"""

import getpass
import argparse

from move_api import (
    move_connect, move_disconnect, move_list_providers, move_get_provider,
    move_get_target_ids, move_get_workload, move_get_source_cluster_uuid,
    move_list_plans, move_create_plan, move_prepare_plan, move_start_plan,
)


def main(move_server, username, password, source, target, cluster, container, network, vm_name,
         plan_prefix="", start=False, os_username=None, os_password=None, install_ngt=True):
    plan_name = f"{plan_prefix}{vm_name}"
    result = {"vm": vm_name, "plan": plan_name, "status": "", "detail": ""}

    move = move_connect(move_server, username, password)
    try:
        #* 1. lookups
        providers = move_list_providers(move)
        source_provider = move_get_provider(move, source, providers)
        target_provider = move_get_provider(move, target, providers)
        target_ids = move_get_target_ids(target_provider, cluster, container, network)
        print(f"source {source} -> {source_provider['UUID']}, target {target} -> {target_provider['UUID']}")
        is_nutanix_source = str(source_provider.get("Type", "")).startswith("AOS")

        #* 2. plan for the VM
        print(f"{vm_name} -> plan {plan_name}")
        if plan_name in {plan["MetaData"]["Name"] for plan in move_list_plans(move)}:
            result.update(status="SKIPPED", detail="plan already exists")
            return result

        print(f"inventory refresh on {source}...")
        vm_info = move_get_workload(move, source_provider["UUID"], vm_name)
        source_cluster_uuid = None
        if is_nutanix_source:
            source_cluster_uuid = move_get_source_cluster_uuid(source_provider, vm_info["workload"])

        plan = move_create_plan(
            move, plan_name, source_provider["UUID"], target_provider["UUID"],
            target_ids["cluster_uuid"], target_ids["storage_container_uuid"],
            vm_info["vm_uuid"], vm_info["network_id"], target_ids["network_uuid"],
            install_ngt=install_ngt,
            source_cluster_uuid=source_cluster_uuid, vm_id=vm_info["vm_id"],
        )
        result.update(status="CREATED", detail=plan["plan_uuid"])

        #* 3. optional prepare + start
        if start:
            failures = move_prepare_plan(move, plan["plan_uuid"], vm_info["vm_uuid"], os_username, os_password)
            if failures:
                result.update(status="PREPARE_FAILED", detail="; ".join(failures))
                return result
            move_start_plan(move, plan["plan_uuid"])
            result.update(status="STARTED")
        return result
    except RuntimeError as error:
        result.update(status="FAILED", detail=str(error))
        return result
    finally:
        move_disconnect(move)
        print(f"{result['status']} {result['vm']} {result['plan']} {result['detail']}")


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("-m", "--move", required=True, help="Move IP or FQDN.")
    parser.add_argument("-u", "--username", default="nutanix", help="Move username.")
    parser.add_argument("--source", required=True, help="Source provider name in Move.")
    parser.add_argument("--target", required=True, help="Target provider name in Move.")
    parser.add_argument("--cluster", required=True, help="Target cluster name.")
    parser.add_argument("--container", required=True, help="Target storage container name.")
    parser.add_argument("--network", required=True, help="Target network (subnet) name.")
    parser.add_argument("--vm", required=True, help="Name of the VM to migrate.")
    parser.add_argument("--prefix", default="", help="Prefix for the plan name (plan = <prefix><vm name>).")
    parser.add_argument("--no-ngt", action="store_true", help="Do not install NGT on the migrated VM.")
    parser.add_argument("--start", action="store_true", help="Prepare and start the plan after creation.")
    parser.add_argument("--os-username", help="Guest OS username for VM preparation (with --start).")
    args = parser.parse_args()

    if args.start and not args.os_username:
        parser.error("--start needs --os-username")

    pwd = getpass.getpass(f"Move password for {args.username}: ")
    os_pwd = getpass.getpass(f"Guest OS password for {args.os_username}: ") if args.start else None
    main(args.move, args.username, pwd, args.source, args.target, args.cluster, args.container,
         args.network, args.vm, args.prefix, args.start, args.os_username, os_pwd, not args.no_ngt)