"""Cloud and IaC security topics."""

from typing import Dict, Optional


CLOUD_TOPICS = {
    "iam_wildcard": {
        "id": "iam_wildcard",
        "name": "IAM wildcard permissions",
        "aliases": [
            "iam wildcard",
            "action star",
            "action:*",
            "administratoraccess",
            "overprivileged iam",
            "iam *",
        ],
        "cwe": "CWE-269",
        "summary": (
            "An IAM policy grants Action * or Resource * (or both). The principal "
            "can call any API on any resource in scope, including IAM itself."
        ),
        "impact": "A leaked key or compromised role becomes full account takeover.",
        "remediation": (
            "Replace wildcards with the specific actions and resource ARNs the "
            "workload needs. Deny iam:* unless the role is an administrator. "
            "Review Access Analyzer findings."
        ),
    },
    "iam_passrole": {
        "id": "iam_passrole",
        "name": "iam:PassRole privilege escalation",
        "aliases": [
            "passrole",
            "pass role",
            "iam:passrole",
            "privilege escalation",
            "privesc",
        ],
        "cwe": "CWE-269",
        "summary": (
            "iam:PassRole lets a principal attach a role to a service such as "
            "EC2, Lambda, or Glue. If PassRole is allowed on Resource * and the "
            "principal can also create or update that service, the principal "
            "can run code as a more privileged role."
        ),
        "impact": "Attackers escalate from a limited role to an administrator role.",
        "remediation": (
            "Scope iam:PassRole to specific role ARNs. Pair it with iam:PassedToService "
            "conditions. Do not grant PassRole together with unrestricted "
            "lambda:CreateFunction, ec2:RunInstances, or glue:CreateJob."
        ),
    },
    "public_s3": {
        "id": "public_s3",
        "name": "Public S3 bucket",
        "aliases": [
            "public s3",
            "public bucket",
            "s3 public",
            "public-read",
            "acl public",
            "block public access",
        ],
        "cwe": "CWE-284",
        "summary": (
            "A bucket ACL, bucket policy, or disabled Block Public Access setting "
            "allows anonymous or cross-account reads or writes."
        ),
        "impact": "Attackers list or download objects, or overwrite content.",
        "remediation": (
            "Enable S3 Block Public Access at account and bucket level. Remove "
            "public-read and public-read-write ACLs. Write bucket policies that "
            "name specific principals. Encrypt objects with SSE-KMS."
        ),
    },
    "imdsv1": {
        "id": "imdsv1",
        "name": "IMDSv1 metadata SSRF",
        "aliases": [
            "imdsv1",
            "imds v1",
            "instance metadata",
            "169.254.169.254",
            "metadata service",
            "http tokens optional",
        ],
        "cwe": "CWE-918",
        "summary": (
            "IMDSv1 answers unauthenticated HTTP GET requests to "
            "169.254.169.254. An SSRF bug on the instance can fetch IAM role "
            "credentials from the metadata service."
        ),
        "impact": "Attackers steal temporary AWS keys from the instance role.",
        "remediation": (
            "Require IMDSv2 by setting HttpTokens=required (Terraform: "
            "metadata_options { http_tokens = \"required\" }). Hop limit 1. "
            "Fix the SSRF that reaches the metadata address."
        ),
    },
    "open_security_group": {
        "id": "open_security_group",
        "name": "Overly permissive security group",
        "aliases": [
            "security group",
            "0.0.0.0/0",
            "open security group",
            "world open",
            "ingress all",
            "ssh open",
        ],
        "cwe": "CWE-284",
        "summary": (
            "A security group or firewall rule allows 0.0.0.0/0 or ::/0 to a "
            "management or data port such as 22, 3389, 3306, or 5432."
        ),
        "impact": "The service is reachable from the internet and exposed to scanning and brute force.",
        "remediation": (
            "Restrict ingress to known CIDRs, security groups, or a bastion. "
            "Remove 0.0.0.0/0 from SSH, RDP, and database ports. Prefer SSM "
            "Session Manager over public SSH."
        ),
    },
    "unencrypted_storage": {
        "id": "unencrypted_storage",
        "name": "Unencrypted KMS, RDS, or volume",
        "aliases": [
            "unencrypted rds",
            "unencrypted kms",
            "storage_encrypted",
            "encrypted false",
            "unencrypted volume",
            "no encryption",
        ],
        "cwe": "CWE-311",
        "summary": (
            "RDS, EBS, S3, or a similar store has encryption disabled, or uses "
            "a customer-managed key without rotation or a tight key policy."
        ),
        "impact": "Snapshots, replicas, or stolen disks expose plaintext data.",
        "remediation": (
            "Enable storage encryption with a customer-managed KMS key. Set "
            "storage_encrypted = true on RDS. Enable key rotation. Restrict "
            "kms:Decrypt to the roles that need it."
        ),
    },
    "terraform_misconfig": {
        "id": "terraform_misconfig",
        "name": "Terraform cloud misconfiguration",
        "aliases": [
            "terraform",
            "iac",
            "hcl",
            "tf misconfig",
            "terraform security",
        ],
        "cwe": "CWE-16",
        "summary": (
            "Infrastructure-as-code can declare public buckets, open security "
            "groups, IMDSv1, wildcard IAM, and unencrypted databases. The same "
            "defects apply as in the live cloud APIs."
        ),
        "impact": "A merged plan provisions an insecure environment.",
        "remediation": (
            "Review the plan for public ACLs, 0.0.0.0/0, Action *, "
            "http_tokens optional, and storage_encrypted false. Enforce policy "
            "as code before apply. Keep state encrypted and access-controlled."
        ),
    },
    "gcp_public_bucket": {
        "id": "gcp_public_bucket",
        "name": "Public GCS bucket",
        "aliases": ["gcs public", "allusers", "gcp bucket", "google cloud storage"],
        "cwe": "CWE-284",
        "summary": (
            "A GCS IAM binding grants roles/storage.objectViewer to allUsers or "
            "allAuthenticatedUsers."
        ),
        "impact": "Anyone on the internet can read objects.",
        "remediation": (
            "Remove allUsers and allAuthenticatedUsers bindings. Enable uniform "
            "bucket-level access and public access prevention."
        ),
    },
    "k8s_privileged": {
        "id": "k8s_privileged",
        "name": "Privileged Kubernetes workload",
        "aliases": [
            "privileged pod",
            "hostnetwork",
            "kubernetes privileged",
            "k8s privileged",
            "cluster-admin",
        ],
        "cwe": "CWE-250",
        "summary": (
            "A pod runs privileged, mounts the host filesystem, uses hostNetwork, "
            "or a subject holds cluster-admin."
        ),
        "impact": "A container escape becomes node or cluster compromise.",
        "remediation": (
            "Drop privileged, hostPID, hostNetwork, and hostPath. Apply a "
            "restricted Pod Security Standard. Bind cluster-admin only to break-glass identities."
        ),
    },
}


def lookup_cloud(text):
    # type: (str) -> Optional[Dict]
    if not text:
        return None
    lowered = text.lower()
    best = None
    best_len = 0
    for topic in CLOUD_TOPICS.values():
        for alias in [topic["name"].lower(), topic["id"].replace("_", " ")] + list(topic["aliases"]):
            if alias and alias in lowered and len(alias) > best_len:
                best = topic
                best_len = len(alias)
    return best


def topic_by_id(topic_id):
    # type: (str) -> Optional[Dict]
    return CLOUD_TOPICS.get(topic_id)
