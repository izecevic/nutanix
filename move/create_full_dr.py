""" creates the full DR setup for one category:
        1. an async protection policy (RPO 24h) protecting the VMs of the category
        2. a recovery plan between the same clusters
        3. a recovery stage recovering the VMs of the category
        4. a network mapping (and optional test network) for failover

    Example:
        python create_dr.py -p pc-blanchefleur.emeagso2026.local -u admin \
            -n production -c Environment:Production \
            --primary-cluster blanchefleur --remote-cluster <target cluster name> \
            --primary-subnet vlan-147-gsomove --recovery-subnet <target subnet name> \
            --test-subnet <isolated test subnet name>
"""

import json
import getpass
import argparse

from nutanix_datapolicies_functions import (
    pc_connect, get_local_domain_manager_ext_id,
    build_replication_location, build_schedule, build_replication_configuration,
    create_protection_policy,
    build_dr_location, create_recovery_plan, create_recovery_stage,
    build_network_config, create_network_mapping,
    get_recovery_plan, list_recovery_stages, list_network_mappings,
    get_category_ext_id, get_cluster_ext_id, get_subnet_ext_id,
)


def main(prism_central, username, password, name, category, primary_cluster, remote_cluster,
         primary_subnet, recovery_subnet, test_subnet=None, remote_pc=None,
         local_retention=7, remote_retention=7, delay_secs=0):
    pc = pc_connect(prism_central, username, password)

    #* 1. lookups (names -> extIds)
    key, value = category.split(":", 1)
    category_ext_id = get_category_ext_id(pc, key, value)
    primary_cluster_ext_id = get_cluster_ext_id(pc, primary_cluster)
    remote_cluster_ext_id = get_cluster_ext_id(pc, remote_cluster)
    primary_subnet_ext_id = get_subnet_ext_id(pc, primary_subnet, primary_cluster_ext_id)
    recovery_subnet_ext_id = get_subnet_ext_id(pc, recovery_subnet, remote_cluster_ext_id)
    test_subnet_ext_id = get_subnet_ext_id(pc, test_subnet, remote_cluster_ext_id) if test_subnet else None
    local_pc_ext_id = get_local_domain_manager_ext_id(pc)
    remote_pc_ext_id = remote_pc or local_pc_ext_id   # same PC unless a remote PC extId is given
    print(f"category {category} -> {category_ext_id}")
    print(f"cluster {primary_cluster} -> {primary_cluster_ext_id}, {remote_cluster} -> {remote_cluster_ext_id}")
    print(f"subnet {primary_subnet} -> {primary_subnet_ext_id}, {recovery_subnet} -> {recovery_subnet_ext_id}")
    print(f"prism central -> {local_pc_ext_id}")

    #* 2. protection policy: async, RPO 24h, both directions
    locations = [
        build_replication_location("primary", local_pc_ext_id, [primary_cluster_ext_id], is_primary=True),
        build_replication_location("remote", remote_pc_ext_id, [remote_cluster_ext_id]),
    ]
    schedule = build_schedule(
        rpo_seconds=24 * 3600,
        local_retention=local_retention,
        remote_retention=remote_retention,
        recovery_point_type="CRASH_CONSISTENT",
        start_time="22h:00m",          # first snapshot at 22:00 UTC, remove to start immediately
    )
    configurations = [
        build_replication_configuration("primary", schedule, "remote"),
        build_replication_configuration("remote", schedule, "primary"),
    ]
    policy = create_protection_policy(
        pc, f"pp-{name}", locations, configurations,
        category_ids=[category_ext_id],
        description=f"Async RPO 24h for {category}",
    )
    print(f"protection policy pp-{name} -> {policy['protection_policy_ext_id']}")

    #* 3. recovery plan between the same clusters
    plan = create_recovery_plan(
        pc, f"rp-{name}",
        primary_location=build_dr_location(local_pc_ext_id, [primary_cluster_ext_id]),
        recovery_location=build_dr_location(remote_pc_ext_id, [remote_cluster_ext_id]),
        description=f"Recovery plan for {category}",
    )
    plan_ext_id = plan["recovery_plan_ext_id"]
    print(f"recovery plan rp-{name} -> {plan_ext_id}")

    #* 4. stage 1: recover all VMs of the category
    stage = create_recovery_stage(pc, plan_ext_id, category_ext_ids=[category_ext_id],
                                  priority=1, delay_secs=delay_secs or None)
    print(f"stage 1 -> {stage['stage_ext_id']}")

    #* 5. network mapping (production + optional test network on the recovery side)
    test_network = build_network_config(subnet_ext_id=test_subnet_ext_id) if test_subnet_ext_id else None
    mapping = create_network_mapping(
        pc, plan_ext_id,
        primary_network=build_network_config(subnet_ext_id=primary_subnet_ext_id),
        recovery_network=build_network_config(subnet_ext_id=recovery_subnet_ext_id),
        recovery_test_network=test_network,
    )
    print(f"network mapping -> {mapping['network_mapping_ext_id']}")

    #* 6. summary
    recovery_plan, _ = get_recovery_plan(pc, plan_ext_id)
    recovery_plan["stages"] = list_recovery_stages(pc, plan_ext_id)
    recovery_plan["networkMappings"] = list_network_mappings(pc, plan_ext_id)
    print(json.dumps(recovery_plan, indent=4))


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("-p", "--prism_central", required=True, help="Prism Central IP or FQDN.")
    parser.add_argument("-u", "--username", default="admin", help="Prism Central username.")
    parser.add_argument("-n", "--name", required=True, help="Base name: creates pp-<name> and rp-<name>.")
    parser.add_argument("-c", "--category", required=True, help="Category as key:value, exp: Environment:Production.")
    parser.add_argument("--primary-cluster", required=True, help="Primary (source) cluster name.")
    parser.add_argument("--remote-cluster", required=True, help="Remote (recovery) cluster name.")
    parser.add_argument("--primary-subnet", required=True, help="Subnet name of the VMs on the primary cluster.")
    parser.add_argument("--recovery-subnet", required=True, help="Subnet name on the recovery cluster.")
    parser.add_argument("--test-subnet", help="Isolated subnet name on the recovery cluster for test failover.")
    parser.add_argument("--remote-pc", help="Remote Prism Central extId (omit if both clusters are on the same PC).")
    parser.add_argument("--local-retention", type=int, default=7, help="Recovery points kept locally.")
    parser.add_argument("--remote-retention", type=int, default=7, help="Recovery points kept remotely.")
    parser.add_argument("--delay", type=int, default=0, help="Delay in seconds after the recovery stage.")
    args = parser.parse_args()

    pwd = getpass.getpass(f"Password for {args.username}: ")
    main(args.prism_central, args.username, pwd, args.name, args.category,
         args.primary_cluster, args.remote_cluster, args.primary_subnet, args.recovery_subnet,
         args.test_subnet, args.remote_pc, args.local_retention, args.remote_retention, args.delay)