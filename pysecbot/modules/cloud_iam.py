"""Cloud and IAM specialist replies."""

from pysecbot.knowledge.cloud import lookup_cloud, topic_by_id
from pysecbot.modules.scanner import scan_blocks
from pysecbot.types import CandidateReply


CLOUD_CWES = {"CWE-269", "CWE-284", "CWE-311", "CWE-16"}


def _format(topic):
    return (
        "%s (%s). %s Impact: %s Remediation: %s"
        % (topic["name"], topic["cwe"], topic["summary"], topic["impact"], topic["remediation"])
    )


def propose(understood, session):
    normalized = understood.get("normalized") or ""
    raw = understood.get("raw") or ""
    intent = understood.get("intent")
    if intent == "recall":
        return None
    blocks = understood.get("code_blocks") or []
    findings = scan_blocks(blocks) if blocks else []
    cloud_findings = [item for item in findings if item.language in ("iam", "terraform") or item.cwe in CLOUD_CWES]

    topic = lookup_cloud(normalized) or lookup_cloud(raw)
    if topic is None and cloud_findings:
        # Map scanner hits onto a topic.
        rule = cloud_findings[0].rule_id
        mapping = {
            "iam-wildcard-action": "iam_wildcard",
            "iam-passrole-star": "iam_passrole",
            "iam-principal-star": "public_s3",
            "tf-s3-acl": "public_s3",
            "tf-open-cidr": "open_security_group",
            "tf-open-cidr6": "open_security_group",
            "tf-rds-unencrypted": "unencrypted_storage",
            "tf-imdsv1": "imdsv1",
            "tf-iam-wildcard": "iam_wildcard",
            "tf-rds-public": "open_security_group",
            "tf-gcs-public": "gcp_public_bucket",
        }
        topic = topic_by_id(mapping.get(rule, "terraform_misconfig"))

    if topic is None and not cloud_findings:
        return None

    if cloud_findings and intent == "triage_code":
        # code_triage should usually win on snippets; stay as a strong runner-up.
        score = 8200
    elif intent == "cloud":
        score = 7800
    elif topic is not None:
        score = 7300
    else:
        score = 6000

    if intent == "remediate":
        score -= 500

    if topic is None:
        topic = topic_by_id("terraform_misconfig")

    text = _format(topic)
    if cloud_findings:
        hit = cloud_findings[0]
        text = (
            "Scanner hit: %s (%s). Evidence: %s. %s"
            % (hit.title, hit.cwe, hit.evidence, text)
        )

    return CandidateReply(
        module="cloud_iam",
        score=score,
        text=text,
        metadata={
            "cwe": (cloud_findings[0].cwe if cloud_findings else topic["cwe"]),
            "topic": topic["id"],
            "findings": [item.as_dict() for item in cloud_findings],
        },
    )
