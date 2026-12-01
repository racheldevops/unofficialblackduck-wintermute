from __future__ import annotations

import copy
import hashlib
import json
import math
import os
import re
import sys
import time
import uuid
from collections import Counter, defaultdict

from wintermute.blackduck.cache import ApiResponseCache
from wintermute.blackduck.circuit_recovery import run_with_circuit_recovery
from wintermute.blackduck.client import BlackDuckClient
from wintermute.blackduck.collector import collect_targets
from wintermute.blackduck.criteria import CollectionCriteria
from wintermute.blackduck.custom_fields import find_named_custom_field_resolved
from wintermute.blackduck.inventory import build_project_version_inventory
from wintermute.blackduck.models import CollectionTarget, LineageContext
from wintermute.blackduck.occurrences import same_instance_url
from wintermute.blackduck.product_lineage import ProductLineageCache
from wintermute.blackduck.serialization import normalized_finding_payload
from wintermute.jira import findings_hierarchy_plan as hierarchy
from wintermute.jira import findings_to_jira as publisher
from wintermute.jira import pipeline_workflow as workflow
from wintermute.jira.pipeline_lock import PipelineLock
from wintermute.jira.product_bom_exploit import load_exploit_markers
from wintermute.jira.product_digest_recency import filter_recent_findings
from wintermute.jira.product_published_recency import filter_published_findings
from wintermute.jira.product_publishing import publish, save
from wintermute.paths import output_root


ROLES = ("maintainer", "owner", "supporter", "securitymanager")
DEFAULT_STATUSES = ("NEW",)
IDENTIFIER_YEAR = re.compile(r"(?:CVE|BDSA)-([0-9]{4})-[0-9]+", re.IGNORECASE)


def normalize(value):
    return re.sub(r"[\s-]+", "_", str(value or "").strip().upper())


def normalize_phase(value):
    phase = normalize(value)
    return "LTS" if phase == "LONG_TERM_SUPPORT" else phase


def settings_from(config):
    raw = config.get("product_reporting", {})
    if not isinstance(raw, dict):
        raise RuntimeError("product_reporting must be an object")
    if type(raw.get("enabled", False)) is not bool:
        raise RuntimeError("product_reporting.enabled must be boolean")
    if not raw.get("enabled", False):
        return None
    settings = copy.deepcopy(raw)
    for key in ("policy_custom_field", "entity_custom_field"):
        value = settings.get(key)
        if not isinstance(value, str) or not value.strip():
            raise RuntimeError(f"product_reporting.{key} must be configured")
        settings[key] = value.strip()

    for key, default in (
        ("phases", ["RELEASED", "LTS"]),
        ("remediation_statuses", list(DEFAULT_STATUSES)),
        ("exploit_maturity_available_values", ["PROOF_OF_CONCEPT", "FUNCTIONAL", "HIGH"]),
        ("exploit_maturity_unavailable_values", ["UNPROVEN"]),
    ):
        values = settings.get(key, default)
        if not isinstance(values, list) or not all(
            isinstance(value, str) and value.strip() for value in values
        ):
            raise RuntimeError(f"product_reporting.{key} must be a string list")
        if key in {"phases", "remediation_statuses"} and not values:
            raise RuntimeError(f"product_reporting.{key} must not be empty")
        convert = normalize_phase if key == "phases" else normalize
        settings[key] = sorted({convert(value) for value in values})

    for key, default in (("minimum_score", 7.0), ("exploit_minimum_score", 4.0)):
        value = settings.get(key, default)
        if (
            type(value) not in (int, float)
            or not math.isfinite(value)
            or not 0 <= value <= 10
        ):
            raise RuntimeError(f"product_reporting.{key} must be between 0 and 10")
        settings[key] = float(value)
    if settings["exploit_minimum_score"] > settings["minimum_score"]:
        raise RuntimeError("Exploit threshold exceeds ordinary threshold")

    depth = settings.get("added_project_depth", 1)
    if type(depth) is not int or not 1 <= depth <= 10:
        raise RuntimeError("added_project_depth must be between 1 and 10")
    settings["added_project_depth"] = depth
    settings.setdefault("include_direct_product_findings", True)
    if type(settings["include_direct_product_findings"]) is not bool:
        raise RuntimeError(
            "product_reporting.include_direct_product_findings must be boolean"
        )
    settings.setdefault("allow_task_identity_migration", False)
    if type(settings["allow_task_identity_migration"]) is not bool:
        raise RuntimeError("allow_task_identity_migration must be boolean")

    settings.setdefault("exploit_maturity_field", "cvss3.temporalMetrics.exploitability")
    if settings["exploit_maturity_field"] not in {
        "", "cvss2.temporalMetrics.exploitability",
        "cvss3.temporalMetrics.exploitability", "cvss4.exploitMaturity",
    }:
        raise RuntimeError("Unsupported exploit_maturity_field")
    if set(settings["exploit_maturity_available_values"]) & set(
        settings["exploit_maturity_unavailable_values"]
    ):
        raise RuntimeError("Exploit maturity value lists overlap")

    names = settings.get("product_display_names", {})
    if not isinstance(names, dict) or not all(
        isinstance(key, str) and key.strip()
        and isinstance(value, str) and value.strip()
        and not any(ord(character) < 32 for character in value)
        for key, value in names.items()
    ):
        raise RuntimeError("product_display_names must map names to display names")
    settings["product_display_names"] = names
    return settings


def responsibility_metadata(description):
    empty = {"roles": {}, "missing_roles": list(ROLES)}
    if description is None or description == "":
        return {"status": "missing", **empty}
    if not isinstance(description, str):
        return {"status": "invalid-schema", **empty}
    if not description.strip():
        return {"status": "missing", **empty}
    if len(description.encode("utf-8")) > 65536:
        return {"status": "too-large", **empty}

    def unique(pairs):
        result = {}
        for key, value in pairs:
            if key in result:
                raise ValueError("Duplicate JSON key")
            result[key] = value
        return result

    try:
        payload = json.loads(description, object_pairs_hook=unique)
    except (ValueError, RecursionError):
        return {"status": "invalid-json", **empty}
    info = payload.get("info") if isinstance(payload, dict) else None
    if not isinstance(info, dict):
        return {"status": "invalid-schema", **empty}
    roles = {
        role: info[role].strip()
        for role in ROLES
        if isinstance(info.get(role), str)
        and info[role].strip()
        and len(info[role]) <= 512
        and not any(ord(character) < 32 for character in info[role])
    }
    missing = [role for role in ROLES if role not in roles]
    return {
        "status": "incomplete" if missing else "complete",
        "roles": roles,
        "missing_roles": missing,
    }


class ProductClient(BlackDuckClient):
    product_occurrence_evidence = True
    cache_raw_gets = False

    def _make_url(self, url_or_path, params=None):
        return same_instance_url(
            self, super()._make_url(url_or_path, params)
        )

    def _fetch_paged_items(self, url_or_path, params, page_limit):
        rows = []
        seen_pages = set()
        total = None
        offset = 0
        for _ in range(10000):
            parameters = dict(params or {})
            parameters.update(offset=offset, limit=page_limit)
            payload = self.get(url_or_path, parameters)
            if not isinstance(payload, dict) or not isinstance(payload.get("items"), list):
                raise RuntimeError("Black Duck collection has no items array")
            page = payload["items"]
            if not all(isinstance(item, dict) for item in page):
                raise RuntimeError("Black Duck collection contains invalid items")
            reported_total = payload.get("totalCount")
            if reported_total is not None:
                if type(reported_total) is not int or reported_total < 0:
                    raise RuntimeError("Black Duck totalCount is invalid")
                if total is not None and total != reported_total:
                    raise RuntimeError("Black Duck collection changed during pagination")
                total = reported_total
            if not page:
                if total is not None and offset < total:
                    raise RuntimeError("Black Duck pagination ended before totalCount")
                return rows, total
            digest = hashlib.sha256(
                json.dumps(page, sort_keys=True).encode()
            ).hexdigest()
            if digest in seen_pages:
                raise RuntimeError("Black Duck pagination repeated a page")
            seen_pages.add(digest)
            rows.extend(page)
            offset += len(page)
            if total is not None and offset >= total:
                if offset != total:
                    raise RuntimeError("Black Duck collection exceeds totalCount")
                return rows, total
        raise RuntimeError("Black Duck pagination limit exceeded")

    def paged_get(self, url_or_path, params=None, limit=None):
        from urllib.parse import urlsplit
        path = urlsplit(url_or_path).path
        if path.rstrip("/").endswith("/vulnerable-bom-components"):
            rows, _ = self._fetch_paged_items(
                url_or_path, params,
                limit if limit is not None else self.page_limit,
            )
            return rows
        return super().paged_get(url_or_path, params=params, limit=limit)


class EvidenceCriteria(CollectionCriteria):
    def score_passes(self, value):
        return True


class ProductLock(PipelineLock):
    def lock_held_exception(self, message):
        return workflow.PipelineFailure(message, workflow.EXIT_LOCKED)


def field_value(client, fields, name):
    found, value = find_named_custom_field_resolved(client, fields, name)
    if not found or "/api/custom-fields/objects/" in value:
        return ""
    return value


def select_products(client, inventory, args, settings, report):
    selected = []
    metadata = {}
    excluded_projects = set()
    for item in inventory.items:
        ref = item.project_version
        if ref.project in args.exclude_parent_project:
            continue
        if args.only_parent_project and ref.project != args.only_parent_project:
            continue
        if (
            args.project_name_contains
            and args.project_name_contains.casefold() not in ref.project.casefold()
        ):
            continue
        if args.only_parent_version and ref.version != args.only_parent_version:
            continue
        if not ref.project_href:
            raise RuntimeError("Inventory project has no resource URL")

        if ref.project_href not in metadata:
            project = client.get(ref.project_href)
            if not isinstance(project, dict) or project.get("name") != ref.project:
                raise RuntimeError("Project metadata does not match inventory")
            fields = client.paged_get(ref.project_href + "/custom-fields")
            metadata[ref.project_href] = {
                "policy": field_value(client, fields, settings["policy_custom_field"]),
                "entity": field_value(client, fields, settings["entity_custom_field"]),
                "people": responsibility_metadata(project.get("description")),
            }
            report["responsibility_metadata"].append({
                "project": ref.project,
                **metadata[ref.project_href]["people"],
            })

        data = metadata[ref.project_href]
        policy_active = data["policy"].strip().casefold() == "true"
        if not policy_active:
            if ref.project_href not in excluded_projects:
                report["excluded_products"].append({
                    "project": ref.project,
                    "reason": "policy-not-active",
                })
                excluded_projects.add(ref.project_href)
            continue
        if not data["entity"].strip() and ref.project_href not in excluded_projects:
            report.setdefault("entity_warnings", []).append({
                "project": ref.project,
                "reason": "entity-missing-or-unresolved",
            })
            excluded_projects.add(ref.project_href)
        if not ref.phase:
            raise RuntimeError(f"Version phase is missing: {ref.project} / {ref.version}")
        phase = normalize_phase(ref.phase)
        if phase not in settings["phases"]:
            report["excluded_versions"].append({
                "project": ref.project,
                "version": ref.version,
                "phase": phase,
                "reason": "phase-not-eligible",
            })
            continue
        selected.append({
            "ref": ref,
            "project": ref.project,
            "version": ref.version,
            "href": ref.version_href,
            "display_name": settings["product_display_names"].get(ref.project, ref.project),
            "phase": phase,
            "entity": data["entity"],
            "people": data["people"],
        })
    return selected


def collection_targets(lineage, products, args, settings, report):
    targets = {}
    eligible_hrefs = set()
    for product in products:
        root = product["ref"]
        direct_children = [
            context.child
            for context in lineage.load(root)
            if context.child.version_href
            and context.child.version_href != root.version_href
            and context.child.project_href
            and context.child.project_href != root.project_href
            and context.child.project not in args.exclude_child_project
        ]
        if not direct_children:
            report.setdefault("excluded_non_parent_versions", []).append({
                "project": root.project,
                "version": root.version,
                "version_href": root.version_href,
                "reason": "no-distinct-added-project",
            })
            continue

        eligible_hrefs.add(root.version_href)
        queue = [(root, 0)]
        seen = set()
        while queue:
            ref, depth = queue.pop(0)
            if ref.version_href in seen:
                continue
            seen.add(ref.version_href)
            if len(seen) > 10000:
                raise RuntimeError("Added-project traversal exceeded 10000 versions")
            if depth and ref.project in args.exclude_child_project:
                continue
            context = LineageContext(
                parent=root,
                child=ref,
                detection_method="direct-product" if depth == 0 else "added-project",
            )
            previous = targets.get(ref.identity_key, CollectionTarget(ref))
            targets[ref.identity_key] = previous.with_contexts([context])
            report["relationships"].append({
                "product_href": root.version_href,
                "source_href": ref.version_href,
                "source_project": ref.project,
                "source_version": ref.version,
                "depth": depth,
            })
            if depth < settings["added_project_depth"]:
                children = (
                    direct_children if depth == 0
                    else [context.child for context in lineage.load(ref)]
                )
                queue.extend((child, depth + 1) for child in children)
    report["eligible_product_hrefs"] = sorted(eligible_hrefs)
    report["lineage_cache"] = {
        "reused": lineage.reused,
        "scanned": lineage.scanned,
        "path": str(lineage.path),
    }
    return [targets[key] for key in sorted(targets)]


def exploit_decision(evidence, settings):
    """Use explicit advisory evidence only; CVSS maturity is not the marker."""
    exploit = evidence["exploit"]
    if exploit["status"] == "known":
        return exploit["available"], "explicit availability field"
    if exploit["status"] == "invalid-or-conflicting":
        return None, "invalid or conflicting explicit availability"
    return None, "explicit exploit availability not provided"


def qualifies(score, exploit, settings):
    if type(score) not in (int, float):
        return False
    if not 0 <= score <= 10 or not math.isfinite(score):
        return False
    return score >= settings["minimum_score"] or (
        score >= settings["exploit_minimum_score"] and exploit is True
    )


def filter_findings_by_identifier_year(findings, years, report):
    """Select by the year written in a CVE/BDSA ID, not a discovery date."""
    findings = list(findings)
    chosen = set(years)
    report["vulnerability_years"] = sorted(chosen)
    if not chosen:
        report["excluded_by_vulnerability_year"] = 0
        return findings

    selected = []
    for finding in findings:
        match = IDENTIFIER_YEAR.fullmatch(str(finding.vulnerability or "").strip())
        if match and int(match.group(1)) in chosen:
            selected.append(finding)
    report["excluded_by_vulnerability_year"] = len(findings) - len(selected)
    return selected


def project_findings(findings, products, args, settings, report, *, client=None):
    products_by_href = {product["href"]: product for product in products}
    rows = []
    legacy = set()
    unresolved = []
    exclusions = Counter()
    marker_cache = {}
    marker_failures = {}

    for finding in findings:
        if args.only_vulnerability and finding.vulnerability != args.only_vulnerability:
            continue
        occurrences = finding.attributes.get("blackduck_occurrences")
        if not isinstance(occurrences, list) or not occurrences:
            raise RuntimeError("Shared collector did not preserve occurrence evidence")

        legacy_id = hierarchy.node_external_id("bd_cve_project", [
            finding.vulnerability,
            finding.project_version.project,
            finding.project_version.version,
            finding.project_version.version_href,
        ])
        legacy.add(hierarchy.node_lookup_label(legacy_id, 24))

        for occurrence in occurrences:
            if occurrence["project_version_href"] != finding.project_version.version_href:
                raise RuntimeError("Occurrence belongs to another source version")
            if occurrence["vulnerability"] != finding.vulnerability:
                raise RuntimeError("Occurrence advisory differs from normalized finding")

            score_data = occurrence["overall_score"]
            if score_data["status"] != "known":
                unresolved.append({
                    "occurrence": occurrence["occurrence_href"],
                    "reason": "overall-score-" + score_data["status"],
                })
                continue
            score = score_data["value"]
            if (
                type(score) not in (int, float)
                or not math.isfinite(score)
                or not 0 <= score <= 10
            ):
                unresolved.append({
                    "occurrence": occurrence["occurrence_href"],
                    "reason": "overall-score-invalid",
                })
                continue
            if score < settings["exploit_minimum_score"]:
                exclusions["score-below-minimum"] += 1
                continue

            if score < settings["minimum_score"]:
                if client is not None:
                    href = finding.project_version.version_href
                    if href not in marker_cache and href not in marker_failures:
                        try:
                            marker_cache[href] = load_exploit_markers(client, href)
                        except RuntimeError as error:
                            if getattr(args, "strict", True):
                                raise
                            marker_failures[href] = str(error)

                    if href in marker_failures:
                        exclusions["exploit-marker-read-failed"] += 1
                        continue

                    marker = marker_cache[href].get(finding.vulnerability)
                    exploit = marker if type(marker) is bool else None
                    exploit_source = "source project-version BOM exploitAvailable"
                else:
                    # Allows isolated, offline tests to supply explicit evidence.
                    # The production pipeline always supplies the client above.
                    exploit, exploit_source = exploit_decision(occurrence, settings)

                if exploit is None:
                    unresolved.append({
                        "occurrence": occurrence["occurrence_href"],
                        "reason": "BOM exploitAvailable missing or invalid"
                        if client is not None else exploit_source,
                    })
                    continue
            else:
                exploit = None
                exploit_source = "score meets ordinary threshold"

            if not qualifies(score, exploit, settings):
                exclusions["score-exploit-rule"] += 1
                continue

            status = normalize(occurrence["remediation_status"])
            if occurrence["remediation_evidence_status"] != "known":
                unresolved.append({
                    "occurrence": occurrence["occurrence_href"],
                    "reason": "remediation-" + occurrence["remediation_evidence_status"],
                })
                continue

            for context in finding.lineage_contexts:
                product = products_by_href.get(context.parent.version_href)
                if product is None:
                    continue
                if (
                    not settings.get("include_direct_product_findings", True)
                    and finding.project_version.version_href == product["href"]
                ):
                    continue
                rows.append({
                    "product": product["project"],
                    "product_display_name": product["display_name"],
                    "product_version": product["version"],
                    "product_href": product["href"],
                    "phase": product["phase"],
                    "entity": product["entity"],
                    "people": product["people"],
                    "source_project": finding.project_version.project,
                    "source_version": finding.project_version.version,
                    "source_href": finding.project_version.version_href,
                    "component": finding.component,
                    "component_version": finding.component_version,
                    "component_href": finding.component_href,
                    "vulnerability": finding.vulnerability,
                    "severity": occurrence.get("severity") or finding.severity,
                    "score": score,
                    "exploit_available": exploit,
                    "exploit_source": exploit_source,
                    "remediation_status": status,
                    "evidence": occurrence,
                })

    report["unresolved_product_evidence"] = unresolved
    report["excluded_occurrence_counts"] = dict(exclusions)
    report["exploit_marker_read_failures"] = marker_failures
    unique = {}
    for row in rows:
        identity = (
            row["product_href"],
            row["vulnerability"],
            row["evidence"]["occurrence_href"],
        )
        previous = unique.get(identity)
        if previous is not None and previous != row:
            raise RuntimeError("Conflicting evidence for the same occurrence")
        unique[identity] = row
    return [unique[key] for key in sorted(unique)], sorted(legacy)


def literal(value):
    return re.sub(
        r"[{}\[\]|]", " ", " ".join(str(value or "").splitlines())
    ).strip()


def group_stats(rows):
    counts = Counter(row["severity"] for row in rows)
    severity = next(
        (value for value in ("CRITICAL", "HIGH", "MEDIUM", "LOW") if counts[value]),
        "UNKNOWN",
    )
    return severity, {
        "finding_count": len(rows),
        "component_count": len({
            row["component_href"] or (row["component"], row["component_version"])
            for row in rows
        }),
        "vulnerability_count": len({row["vulnerability"] for row in rows}),
        "affected_project_version_count": len({row["product_href"] for row in rows}),
        "max_score": max(row["score"] for row in rows),
        "min_score": min(row["score"] for row in rows),
        **{
            f"{level.lower()}_count": counts[level]
            for level in ("CRITICAL", "HIGH", "MEDIUM", "LOW")
        },
    }


def task_description(rows):
    first = rows[0]
    people = first["people"]
    lines = [
        "Black Duck affected-product report.",
        f"Product: {literal(first['product_display_name'])}",
        f"Black Duck project: {literal(first['product'])}",
        f"Version: {literal(first['product_version'])}",
        f"Phase: {literal(first['phase'])}",
        f"Vulnerability: {literal(first['vulnerability'])}",
        f"Entity: {literal(first['entity'])}",
        f"Product version URL: {literal(first['product_href'])}",
        "",
        "Product responsibilities:",
        f"Metadata status: {people['status']}",
        *[
            f"- {role}: {literal(people['roles'].get(role, 'not provided'))}"
            for role in ROLES
        ],
        "",
        "Remediation states belong to the named source occurrences.",
        "Child states are not asserted to be independent product decisions.",
        "Exploit maturity does not establish reachability or exploitation in this product.",
        "",
        "||Source project/version||Component/version||Overall Score||Exploit evidence||Remediation||",
    ]
    for row in rows:
        lines.append("|" + "|".join(literal(value) for value in (
            f"{row['source_project']} / {row['source_version']}",
            f"{row['component']} / {row['component_version']}",
            row["score"],
            row["exploit_source"],
            row["remediation_status"],
        )) + "|")
        lines.append("Occurrence: " + literal(row["evidence"]["occurrence_href"]))
        lines.append("Advisory: " + literal(row["evidence"]["advisory_href"]))
        if row["evidence"]["origin_href"]:
            lines.append("Origin: " + literal(row["evidence"]["origin_href"]))
    return "\n".join(lines)


def build_nodes(rows, config):
    groups = defaultdict(list)
    for row in rows:
        groups[row["vulnerability"]].append(row)
    nodes = []
    for vulnerability, findings in sorted(groups.items()):
        epic_id = hierarchy.vulnerability_epic_external_id(vulnerability)
        epic_label = hierarchy.node_lookup_label(epic_id, 24)
        severity, stats = group_stats(findings)
        products = defaultdict(list)
        for row in findings:
            products[row["product_href"]].append(row)
        nodes.append({
            "node_type": "epic",
            "external_id": epic_id,
            "lookup_label": epic_label,
            "parent_external_id": "",
            "summary": hierarchy.build_cve_epic_summary(vulnerability),
            "description": "\n".join([
                f"Vulnerability: {literal(vulnerability)}",
                "Affected product versions:",
                *[
                    f"- {literal(group[0]['product_display_name'])} / "
                    f"{literal(group[0]['product_version'])}"
                    for _, group in sorted(products.items())
                ],
            ]),
            "labels": ["blackduck", "bd_rollup_cve", epic_label],
            "context": {"vulnerability": vulnerability, "severity": severity},
            "stats": stats,
        })
        for href, group in sorted(products.items()):
            first = group[0]
            severity, stats = group_stats(group)
            task_id = hierarchy.node_external_id("bd_cve_product", [vulnerability, href])
            label = hierarchy.node_lookup_label(task_id, 24)
            alert = publisher.configured_alert_severity(severity, config)
            nodes.append({
                "node_type": "story",
                "external_id": task_id,
                "lookup_label": label,
                "parent_external_id": epic_id,
                "summary": hierarchy.truncate(
                    f"Black Duck: {alert} Alert - {first['product_display_name']} "
                    f"- version {first['product_version']}", 255,
                ),
                "description": task_description(group),
                "product_report": {
                    "schema_version": 1,
                    "rows": copy.deepcopy(group),
                },
                "labels": ["blackduck", "bd_rollup_product_version", label, epic_label],
                "context": {
                    "vulnerability": vulnerability,
                    "severity": severity,
                    "affected_project": first["product_display_name"],
                    "affected_version": first["product_version"],
                    "affected_project_version_href": href,
                    "parent_project": first["product"],
                    "parent_version": first["product_version"],
                    "parent_version_href": href,
                    "entity": first["entity"],
                    "product_phase": first["phase"],
                    "responsibilities": first["people"],
                    "components": sorted({row["component"] for row in group}),
                    "component_versions": sorted({row["component_version"] for row in group}),
                    "cvss_vector": ";".join(sorted({
                        vector for row in group
                        for vector in row["evidence"]["cvss_vectors"].values()
                    })),
                },
                "stats": stats,
            })
    return sorted(nodes, key=publisher.hierarchy_node_sort_key)


def select_collected_findings(collection, targets, report):
    target_hrefs = {
        target.project_version.version_href
        for target in targets
    }
    failed_hrefs = {
        failure.project_version_href
        for failure in collection.failures
    }
    if collection.failures and (
        not all(failed_hrefs)
        or not failed_hrefs.issubset(target_hrefs)
    ):
        raise RuntimeError(
            "Cannot safely exclude failed Black Duck targets "
            "without valid project-version URLs"
        )

    excluded_hrefs = {
        failure.project_version_href
        for failure in collection.failures
        if failure.stage != "component-details"
    }
    partial_hrefs = failed_hrefs - excluded_hrefs
    report["excluded_failed_source_versions"] = sorted(excluded_hrefs)
    report["partially_collected_source_versions"] = sorted(partial_hrefs)
    return [
        finding for finding in collection.findings
        if finding.project_version.version_href not in excluded_hrefs
    ]


def validate_publishable_nodes(nodes):
    for node in nodes:
        if node.get("node_type") != "story":
            continue
        report = node.get("product_report")
        rows = report.get("rows") if isinstance(report, dict) else None
        if not isinstance(rows, list) or not rows:
            raise RuntimeError("Product Task has no qualified occurrences")
        for row in rows:
            evidence = row.get("evidence") if isinstance(row, dict) else None
            score = evidence.get("overall_score") if isinstance(evidence, dict) else None
            if (
                not isinstance(evidence, dict)
                or not isinstance(score, dict)
                or score.get("status") != "known"
                or type(score.get("value")) not in (float, int)
                or not math.isfinite(score["value"])
                or evidence.get("remediation_evidence_status") != "known"
                or not isinstance(evidence.get("remediation_status"), str)
                or not evidence["remediation_status"].strip()
                or not isinstance(evidence.get("occurrence_href"), str)
                or not evidence["occurrence_href"]
                or row.get("vulnerability") != evidence.get("vulnerability")
                or row.get("remediation_status") != normalize(evidence["remediation_status"])
                or row.get("score") != score["value"]
            ):
                raise RuntimeError("Product Task contains unresolved occurrence evidence")


def publish_qualified_nodes(
    args, prepared, nodes, state_path, run_dir, legacy_labels, settings, report,
):
    unresolved = bool(report["unresolved_product_evidence"])
    if unresolved and args.apply and not args.dry_run and not nodes:
        raise RuntimeError(
            "Apply blocked: no fully evidenced product findings; "
            "see product-selection.json"
        )
    validate_publishable_nodes(nodes)
    return publish(
        args, prepared, nodes, state_path, run_dir, legacy_labels, settings
    )


def warning_summary(report, failures):
    return {
        "collection_failures_by_stage": dict(sorted(
            Counter(failure.stage for failure in failures).items()
        )),
        "unresolved_occurrences_by_reason": dict(sorted(
            Counter(
                str(item.get("reason") or "unknown")
                for item in report["unresolved_product_evidence"]
            ).items()
        )),
        "partially_collected_source_versions": len(
            report["partially_collected_source_versions"]
        ),
        "excluded_failed_source_versions": len(
            report["excluded_failed_source_versions"]
        ),
        "exploit_marker_read_failed_source_versions": len(
            report.get("exploit_marker_read_failures", {})
        ),
    }


def publish_outcome(args, *, unresolved, failures):
    if unresolved:
        if getattr(args, "strict", True):
            return (
                "partial" if args.apply and not args.dry_run
                else "planned-incomplete"
            ), 2, False
        return "partial", 0, False
    if failures:
        return "partial", 0, False
    return ("succeeded" if args.apply and not args.dry_run else "planned"), 0, True


def validate_run_options(args):
    if args.hierarchy_limit is not None:
        raise RuntimeError("Remove --hierarchy-limit for complete product aggregation")
    if args.only_subproject:
        raise RuntimeError("Select product scope rather than --only-subproject")
    if args.threshold != 7.0 or args.score_field != "overallScore":
        raise RuntimeError("Configure product thresholds in product_reporting")
    if args.entity_custom_field or args.require_entity:
        raise RuntimeError("Configure product entity in product_reporting")
    if args.apply and not args.dry_run and (
        args.max_create is None or args.max_create < 1
    ):
        raise RuntimeError("Product apply requires --max-create")


def run(args, config):
    settings = settings_from(config)
    if settings is None:
        raise RuntimeError("Product reporting is not enabled")
    workflow.validate_args(args)
    validate_run_options(args)
    years = getattr(args, "vulnerability_year", [])
    if not isinstance(years, list) or any(
        type(year) is not int or not 1000 <= year <= 9999
        for year in years
    ):
        raise workflow.PipelineFailure(
            "--vulnerability-year requires a four-digit year",
            workflow.EXIT_ARGUMENT_ERROR,
        )
    years = sorted(set(years))
    days = getattr(args, "first_detected_within_days", None)
    if days is not None and (
        type(days) is not int or not 1 <= days <= 3650
    ):
        raise workflow.PipelineFailure(
            "--first-detected-within-days requires an integer from 1 to 3650",
            workflow.EXIT_ARGUMENT_ERROR,
        )
    published_days = getattr(args, "published_within_days", None)
    if published_days is not None and (
        type(published_days) is not int or not 1 <= published_days <= 3650
    ):
        raise workflow.PipelineFailure(
            "--published-within-days requires an integer from 1 to 3650",
            workflow.EXIT_ARGUMENT_ERROR,
        )

    root = output_root() / "jira"
    run_id = time.strftime("%Y%m%dT%H%M%SZ", time.gmtime()) + "-" + uuid.uuid4().hex[:8]
    run_dir = root / "runs" / run_id
    run_dir.mkdir(parents=True, exist_ok=False)
    started = time.monotonic()
    report = {
        "run_id": run_id,
        "status": "started",
        "reporting_mode": "product-vulnerability",
        "mode": "apply" if args.apply and not args.dry_run else "dry-run",
        "remediation_policy": "originating-occurrence",
        "exploit_maturity_field": settings["exploit_maturity_field"],
        "vulnerability_years": years,
        "excluded_by_vulnerability_year": 0,
        "first_detected_within_days": days,
        "published_within_days": published_days,
        "excluded_products": [],
        "excluded_versions": [],
        "responsibility_metadata": [],
        "relationships": [],
        "unresolved_product_evidence": [],
        "finalization_errors": [],
    }
    with ProductLock(root / "pipeline.lock", run_id, args.lock_stale_seconds):
        cache = None
        lineage = None
        primary_error = None
        successful = False
        try:
            save(root / "pipeline-run-summary.json", report)
            workflow.validate_environment(args, output_root())
            prepared = publisher.deep_merge(
                copy.deepcopy(publisher.DEFAULT_CONFIG), copy.deepcopy(config)
            )
            if args.preflight_only:
                report["status"] = "configuration-validated"
                report["exit_code"] = 0
                successful = True
                return 0

            cache = ApiResponseCache.load(
                path=str(root / "cache" / "product-advisories.json"),
                base_url=os.environ["BLACKDUCK_URL"],
                max_age_hours=20,
                refresh=args.refresh_blackduck_cache,
                max_entries=5000,
                debug=args.debug,
            )
            client = ProductClient(
                base_url=os.environ["BLACKDUCK_URL"],
                api_token=os.environ["BLACKDUCK_API_TOKEN"],
                insecure=args.insecure,
                ca_bundle=args.ca_bundle,
                timeout=args.rollup_timeout,
                retries=args.rollup_retries,
                retry_delay=args.retry_delay,
                page_limit=args.page_limit,
                debug=args.debug,
                api_cache=cache,
            )
            run_with_circuit_recovery(client.authenticate)
            discovery_client = client.clone_for_uncached_reads()
            inventory = run_with_circuit_recovery(
                lambda: build_project_version_inventory(
                    discovery_client, workers=args.parent_workers, debug=args.debug
                )
            )
            if inventory.failures:
                save(run_dir / "inventory-failures.json", [
                    vars(failure) for failure in inventory.failures
                ])
                raise RuntimeError("Black Duck inventory is incomplete")

            products = select_products(
                discovery_client, inventory, args, settings, report
            )
            lineage = ProductLineageCache(
                root / "cache" / "product-lineage.json",
                discovery_client,
                inventory,
                resolve_bom_names=args.resolve_bom_names,
                refresh=args.refresh_parents,
            )
            targets = collection_targets(
                lineage, products, args, settings, report
            )
            eligible_hrefs = set(report["eligible_product_hrefs"])
            eligible_products = [
                product for product in products if product["href"] in eligible_hrefs
            ]
            lineage.save()
            collection = run_with_circuit_recovery(
                lambda: collect_targets(
                    client, targets, EvidenceCriteria(),
                    workers=args.rollup_workers, component_workers=1,
                    vulnerability_id=args.only_vulnerability or "",
                )
            )
            save(run_dir / "normalized-findings.json", [
                normalized_finding_payload(finding)
                for finding in collection.findings
            ])
            failures = list(collection.failures)
            save(run_dir / "collection-failures.json", [
                vars(failure) for failure in failures
            ])
            report["collection_failure_count"] = len(failures)
            report["collection_partial"] = bool(failures)

            if failures and args.strict:
                raise RuntimeError("Black Duck collection is incomplete")

            selected_findings = select_collected_findings(
                collection, targets, report
            )
            selected_findings = filter_findings_by_identifier_year(
                selected_findings, years, report
            )
            selected_findings = run_with_circuit_recovery(
                lambda: filter_recent_findings(
                    client, selected_findings, days, report
                )
            )
            selected_findings = run_with_circuit_recovery(
                lambda: filter_published_findings(
                    client, selected_findings, published_days, report,
                    strict=args.strict,
                )
            )
            rows, legacy_labels = project_findings(
                selected_findings, eligible_products, args, settings, report,
                client=client,
            )
            save(run_dir / "product-findings.json", rows)
            nodes = build_nodes(rows, prepared)
            save(run_dir / "jira-hierarchy-plan.json", {
                "schema_version": hierarchy.SCHEMA_VERSION,
                "hierarchy_mode": "product-vulnerability",
                "nodes": nodes,
                "node_counts": hierarchy.count_nodes(nodes),
            })
            hierarchy.write_summary_csv(str(run_dir / "jira-hierarchy-summary.csv"), nodes)
            hierarchy.write_nodes_csv(str(run_dir / "jira-hierarchy-nodes.csv"), nodes)
            report["selected_product_versions"] = len(eligible_products)
            report["qualified_occurrences"] = len(rows)
            report["node_counts"] = hierarchy.count_nodes(nodes)
            report["source_counts"] = {
                "products": len(eligible_products),
                "targets": len(targets),
                "findings": len(selected_findings),
                "hierarchy_nodes": len(nodes),
            }

            unresolved = bool(report["unresolved_product_evidence"])
            marker_errors = bool(report.get("exploit_marker_read_failures"))
            report["evidence_complete"] = not unresolved and not failures and not marker_errors
            report["unresolved_occurrence_count"] = len(
                report["unresolved_product_evidence"]
            )
            report["warning_summary"] = warning_summary(report, failures)
            if failures or unresolved or marker_errors:
                print(
                    "WARNING: partial Black Duck evidence; "
                    f"summary={json.dumps(report['warning_summary'], sort_keys=True)}. "
                    f"Details: {run_dir}",
                    file=sys.stderr,
                    flush=True,
                )

            if not nodes and (failures or unresolved or marker_errors):
                raise RuntimeError(
                    "No fully evidenced product findings remain; "
                    "nothing can be published"
                )
            if not nodes and not args.allow_empty:
                raise RuntimeError("No eligible product findings")
            if unresolved and args.strict and args.apply and not args.dry_run:
                raise RuntimeError(
                    "Apply blocked: decision-critical evidence is incomplete; "
                    "see product-selection.json"
                )

            results = publish_qualified_nodes(
                args, prepared, nodes,
                root / "state" / "jira-rollup-state.json",
                run_dir, legacy_labels, settings, report,
            )
            report["published_with_unresolved_evidence"] = bool(
                unresolved and args.apply and not args.dry_run
            )
            report["created"] = sum(row["action"] == "created" for row in results)
            report["creation_cap_reached"] = any(
                row["action"] == "skip_max_create_reached" for row in results
            )
            publish_plan_path = run_dir / "jira-rollup-plan.json"
            with publish_plan_path.open(encoding="utf-8") as input_file:
                publish_plan = json.load(input_file)
            publish_plan.update({
                "evidence_complete": report["evidence_complete"],
                "collection_partial": bool(failures),
                "collection_failure_count": len(failures),
                "unresolved_occurrence_count": len(
                    report["unresolved_product_evidence"]
                ),
                "selection_report": "product-selection.json",
                "excluded_unresolved_occurrences": unresolved,
                "published_filter": report.get("published_filter"),
                "exploit_marker_read_failures": report.get("exploit_marker_read_failures"),
            })
            save(publish_plan_path, publish_plan)

            published_errors = bool(
                report.get("published_filter", {}).get("read_failed")
            )
            status, exit_code, promote = publish_outcome(
                args,
                unresolved=unresolved,
                failures=bool(failures) or published_errors or marker_errors,
            )
            report["status"] = status
            report["promoted_outputs"] = (
                workflow.promote_outputs(run_dir, root) if promote else []
            )
            report["exit_code"] = exit_code
            successful = exit_code == 0
            return exit_code
        except BaseException as error:
            primary_error = error
            report["status"] = "interrupted" if isinstance(error, KeyboardInterrupt) else "failed"
            report["error_type"] = type(error).__name__
            report["error"] = str(error)
            report["exit_code"] = 130 if isinstance(error, KeyboardInterrupt) else 2
            raise
        finally:
            for name, operation in (
                ("api-cache", cache.save if cache is not None else None),
                ("lineage-cache", lineage.save if lineage is not None else None),
            ):
                if operation is None:
                    continue
                try:
                    operation()
                except Exception as error:
                    report["finalization_errors"].append({
                        "stage": name, "error_type": type(error).__name__,
                    })

            report["elapsed_seconds"] = round(time.monotonic() - started, 3)
            if report["finalization_errors"] and primary_error is None:
                report["status"] = "finalization-failed"
                report["exit_code"] = 2

            final_error = None
            try:
                save(run_dir / "product-selection.json", report)
                save(run_dir / "pipeline-run-summary.json", report)
                save(root / "pipeline-run-summary.json", report)
                save(run_dir / "checksums.json", {
                    "sha256": {
                        path.name: hashlib.sha256(path.read_bytes()).hexdigest()
                        for path in run_dir.iterdir()
                        if path.is_file() and path.name != "checksums.json"
                    }
                })
                if successful and not report["finalization_errors"]:
                    workflow.prune_run_directories(
                        root / "runs", run_id, args.retain_runs
                    )
            except Exception as error:
                final_error = error
                print(
                    f"Failed to finalize product artifacts: {type(error).__name__}",
                    file=sys.stderr,
                )
            print(f"Product reporting artifacts: {run_dir}", flush=True)
            if primary_error is None:
                if final_error is not None:
                    raise final_error
                if report["finalization_errors"]:
                    raise RuntimeError("Product run cache finalization failed")
