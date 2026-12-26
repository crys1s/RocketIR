"""Create the two OpenSearch accounts: one that loads evidence, one that only reads it."""
import os, sys, time
from opensearchpy import OpenSearch

es = OpenSearch(os.environ["OPENSEARCH_URL"], http_auth=("admin", os.environ["OPENSEARCH_ADMIN_PASS"]),
                verify_certs=False, ssl_show_warn=False, timeout=10)
for attempt in range(60):
    try:
        es.cluster.health(wait_for_status="yellow")
        break
    except Exception as e:
        print(f"Waiting for OpenSearch: {str(e)[:150]}", flush=True)
        time.sleep(5)
else:
    sys.exit("OpenSearch did not start")

API = "/_plugins/_security/api"
roles = {
    "rir_ingest": {"cluster_permissions": ["cluster_composite_ops", "cluster_monitor"],
                   "index_permissions": [{"index_patterns": ["rir-*"], "allowed_actions": ["indices_all"]}, {"index_patterns": ["import-*"], "allowed_actions": ["read", "indices_monitor", "indices:admin/exists", "indices:admin/get"]}]},
    "rir_read": {"cluster_permissions": ["cluster_composite_ops_ro"],
                 "index_permissions": [{"index_patterns": ["rir-*"], "allowed_actions": ["read"]}]},
}
for name, body in roles.items():
    es.transport.perform_request("PUT", f"{API}/roles/{name}", body=body)
for user, role, var in (("rir_ingest", "rir_ingest", "RIR_INGEST_PASS"), ("rir_read", "rir_read", "RIR_READ_PASS")):
    es.transport.perform_request("PUT", f"{API}/internalusers/{user}", body={"password": os.environ[var]})
    es.transport.perform_request("PUT", f"{API}/rolesmapping/{role}", body={"users": [user]})
if os.environ.get("RIR_IMPORT_PASS"):                       # for people who push their own index in; it can't see any case
    es.transport.perform_request("PUT", f"{API}/roles/rir_import", body={"cluster_permissions": ["cluster_composite_ops", "cluster_monitor"], "index_permissions": [{"index_patterns": ["import-*"], "allowed_actions": ["indices_all"]}]})
    es.transport.perform_request("PUT", f"{API}/internalusers/rir_import", body={"password": os.environ["RIR_IMPORT_PASS"]})
    es.transport.perform_request("PUT", f"{API}/rolesmapping/rir_import", body={"users": ["rir_import"]})
print("Accounts ready: rir_ingest, rir_read" + (", rir_import" if os.environ.get("RIR_IMPORT_PASS") else ""))
