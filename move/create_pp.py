""" creates a protection policy only (no recovery plan):
        an async protection policy (RPO 24h by default) protecting the VMs of one category.

    Example:
        python create_pp.py -p pc-blanchefleur.emeagso2026.local -u admin \
            -n pp-production -c Environment:Production \
            --primary-cluster blanchefleur --remote-cluster <target cluster name>
"""

import json
import getpass
import argparse

from nutanix_datapolicies_functions import (
    pc_connect, get_local_domain_manager_ext_id,
    get_category_ext_id, get_cluster_ext_id,
    build_replication_location, build_schedule, build_replication_configuration,
    create_protection_policy, get_protection_policy,
)


def main(prism_central, username, password, policy_name, category, primary_cluster, remote_cluster,
         remote_pc=None, rpo_hours=24, local_retention=7, remote_retention=7, start_time="22h:00m"):
    pc = pc_connect(prism_central, username, password)

    #* 1. lookups (names -> extIds)
    key, value = category.split(":", 1)
    category_ext_id = get_category_ext_id(pc, key, value)
    primary_cluster_ext_id = get_cluster_ext_id(pc, primary_cluster)
    remote_cluster_ext_id = get_cluster_ext_id(pc, remote_cluster)
    local_pc_ext_id = get_local_domain_manager_ext_id(pc)
    remote_pc_ext_id = remote_pc or local_pc_ext_id   # same PC unless a remote PC extId is given
    print(f"category {category} -> {category_ext_id}")
    print(f"cluster {primary_cluster} -> {primary_cluster_ext_id}, {remote_cluster} -> {remote_cluster_ext_id}")
    print(f"prism central -> {local_pc_ext_id}")

    #* 2. locations (primary + remote)
    locations = [
        build_replication_location("primary", local_pc_ext_id, [primary_cluster_ext_id], is_primary=True),
        build_replication_location("remote", remote_pc_ext_id, [remote_cluster_ext_id]),
    ]

    #* 3. schedule: async, keep N recovery points locally and remotely
    schedule = build_schedule(
        rpo_seconds=rpo_hours * 3600,
        local_retention=local_retention,
        remote_retention=remote_retention,
        recovery_point_type="CRASH_CONSISTENT",
        start_time=start_time or None,     # "h:m" UTC, empty = first snapshot immediately
    )

    #* 4. replication in both directions (required by the api)
    configurations = [
        build_replication_configuration("primary", schedule, "remote"),
        build_replication_configuration("remote", schedule, "primary"),
    ]

    #* 5. create and wait for the task
    result = create_protection_policy(
        pc, policy_name, locations, configurations,
        category_ids=[category_ext_id],
        description=f"Async RPO {rpo_hours}h for {category}",
    )
    print(f"protection policy {policy_name} -> {result['protection_policy_ext_id']}")

    policy, _ = get_protection_policy(pc, result["protection_policy_ext_id"])
    print(json.dumps(policy, indent=4))


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("-p", "--prism_central", required=True, help="Prism Central IP or FQDN.")
    parser.add_argument("-u", "--username", default="admin", help="Prism Central username.")
    parser.add_argument("-n", "--name", required=True, help="Protection policy name.")
    parser.add_argument("-c", "--category", required=True, help="Category of the VMs to protect, as key:value.")
    parser.add_argument("--primary-cluster", required=True, help="Primary (source) cluster name.")
    parser.add_argument("--remote-cluster", required=True, help="Remote (target) cluster name.")
    parser.add_argument("--remote-pc", help="Remote Prism Central extId (omit if both clusters are on the same PC).")
    parser.add_argument("--rpo-hours", type=int, default=24, help="RPO in hours.")
    parser.add_argument("--local-retention", type=int, default=7, help="Recovery points kept locally.")
    parser.add_argument("--remote-retention", type=int, default=7, help="Recovery points kept remotely.")
    parser.add_argument("--start-time", default="22h:00m", help="First snapshot time, h:m UTC ('' = immediately).")
    args = parser.parse_args()

    pwd = getpass.getpass(f"Password for {args.username}: ")
    main(args.prism_central, args.username, pwd, args.name, args.category,
         args.primary_cluster, args.remote_cluster, args.remote_pc,
         args.rpo_hours, args.local_retention, args.remote_retention, args.start_time)