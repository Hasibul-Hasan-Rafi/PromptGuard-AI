with open("backend/web.py", "r", encoding="utf-8") as f:
    text = f.read()

# 1. Add GET endpoints before self._send_json(404, {"error": "Not found."})
get_target = '            # GET /api/defense-lab/scenarios\n            if path == "/api/defense-lab/scenarios":\n                scenarios = get_global_defense_lab().list_scenarios()\n                self._send_json(200, {"scenarios": scenarios})\n                return'
if "\r\n" in text:
    get_target = get_target.replace("\n", "\r\n")

get_replacement = get_target + (
"""

            # GET /api/soc/incidents
            if path == "/api/soc/incidents":
                status_filter = query.get("status", [None])[0]
                severity_filter = query.get("severity", [None])[0]
                limit = self._parse_int_param(query.get("limit", ["50"])[0], 50, 1, 100)
                offset = self._parse_int_param(query.get("offset", ["0"])[0], 0, 0, 100000)
                incidents, total = get_global_incident_manager().query_incidents(
                    status=status_filter,
                    severity=severity_filter,
                    limit=limit,
                    offset=offset,
                )
                self._send_json(200, {
                    "incidents": [inc.to_dict() for inc in incidents],
                    "total": total,
                    "limit": limit,
                    "offset": offset,
                })
                return

            # GET /api/soc/incidents/summary
            if path == "/api/soc/incidents/summary":
                summary = get_global_incident_manager().get_incident_summary()
                self._send_json(200, summary)
                return

            # GET /api/soc/incidents/<incident_id>
            if path.startswith("/api/soc/incidents/"):
                inc_id = path[len("/api/soc/incidents/") :].strip()
                inc = get_global_incident_manager().get_incident(inc_id)
                if inc is None:
                    self._send_json(404, {"error": f"Incident '{inc_id}' not found.", "code": "incident_not_found"})
                    return
                self._send_json(200, {"incident": inc.to_dict()})
                return

            # GET /api/soc/correlation
            if path == "/api/soc/correlation":
                clusters = get_global_correlation_engine().get_active_clusters()
                self._send_json(200, {"clusters": [c.to_dict() for c in clusters], "total": len(clusters)})
                return

            # GET /api/soc/correlation/<cluster_id>
            if path.startswith("/api/soc/correlation/"):
                cluster_id = path[len("/api/soc/correlation/") :].strip()
                cluster = get_global_correlation_engine().get_cluster(cluster_id)
                if cluster is None:
                    self._send_json(404, {"error": f"Cluster '{cluster_id}' not found.", "code": "cluster_not_found"})
                    return
                self._send_json(200, {"cluster": cluster.to_dict()})
                return

            # GET /api/soc/audit
            if path == "/api/soc/audit":
                entity_type = query.get("entity_type", [None])[0]
                entity_id = query.get("entity_id", [None])[0]
                limit = self._parse_int_param(query.get("limit", ["100"])[0], 100, 1, 500)
                offset = self._parse_int_param(query.get("offset", ["0"])[0], 0, 0, 100000)
                entries, total = get_global_audit_logger().query_audit_trail(
                    entity_type=entity_type,
                    entity_id=entity_id,
                    limit=limit,
                    offset=offset,
                )
                self._send_json(200, {"audit_entries": entries, "total": total, "limit": limit, "offset": offset})
                return

            # GET /api/soc/audit/verify
            if path == "/api/soc/audit/verify":
                is_valid, broken_seq, details = get_global_audit_logger().verify_chain_integrity()
                self._send_json(200 if is_valid else 409, {
                    "chain_valid": is_valid,
                    "broken_sequence": broken_seq,
                    "details": details,
                    "algorithm": "SHA-256",
                    "storage_model": "append_only_software_chain",
                })
                return

            # GET /api/soc/analytics
            if path == "/api/soc/analytics":
                range_val = query.get("range", [None])[0]
                since_val = query.get("since", [None])[0]
                metrics = get_global_soc_analytics().compute_all_metrics(
                    time_range=range_val,
                    since_timestamp=since_val,
                )
                self._send_json(200, metrics)
                return"""
).replace("\n", "\r\n" if "\r\n" in text else "\n")

assert get_target in text, "get_target not found in web.py"
text = text.replace(get_target, get_replacement, 1)

# 2. Add POST endpoints after post_ir_close
post_target = """            # POST /api/ir/queue/<item_id>/close
            if request_path.startswith("/api/ir/queue/") and request_path.endswith("/close"):
                item_id = request_path[len("/api/ir/queue/") : -len("/close")].strip("/")
                notes = payload.get("reviewer_notes") or payload.get("notes")
                reviewer_id = payload.get("reviewer_id", "local_analyst")

                try:
                    updated = get_global_quarantine_manager().transition_item(
                        item_id=item_id,
                        new_status=QuarantineStatus.CLOSED,
                        reviewer_notes=notes,
                        reviewer_id=reviewer_id,
                        decision=QuarantineDecision.CLOSE,
                    )
                except KeyError as k_err:
                    self._send_json(404, {"error": str(k_err), "code": "item_not_found"})
                    return
                except ValueError as v_err:
                    code = "duplicate_state_transition" if "duplicate" in str(v_err).lower() else "invalid_state_transition"
                    self._send_json(409, {"error": str(v_err), "code": code})
                    return

                self._send_json(200, {"item": updated.to_dict()})
                return"""
if "\r\n" in text:
    post_target = post_target.replace("\n", "\r\n")

post_replacement = post_target + (
"""

            # POST /api/ir/queue/<item_id>/release
            if request_path.startswith("/api/ir/queue/") and request_path.endswith("/release"):
                item_id = request_path[len("/api/ir/queue/") : -len("/release")].strip("/")
                action_type = payload.get("action", "approve").lower()
                release_reason = payload.get("reason") or payload.get("release_reason") or payload.get("reviewer_notes")
                actor = payload.get("actor") or payload.get("reviewer_id") or "authorized_analyst"

                try:
                    if action_type == "request":
                        updated = get_global_quarantine_manager().request_release(
                            item_id=item_id,
                            actor=actor,
                            reason=release_reason,
                        )
                    else:
                        updated = get_global_quarantine_manager().approve_release(
                            item_id=item_id,
                            actor=actor,
                            reason=release_reason,
                        )
                except KeyError as k_err:
                    self._send_json(404, {"error": str(k_err), "code": "item_not_found"})
                    return
                except ValueError as v_err:
                    code = "duplicate_release" if "already" in str(v_err).lower() else "missing_justification"
                    self._send_json(400 if "justification" in code else 409, {"error": str(v_err), "code": code})
                    return

                self._send_json(200, {"item": updated.to_dict()})
                return

            # POST /api/ir/queue/<item_id>/review
            if request_path.startswith("/api/ir/queue/") and request_path.endswith("/review"):
                item_id = request_path[len("/api/ir/queue/") : -len("/review")].strip("/")
                decision_str = str(payload.get("decision") or "").upper().strip()
                reviewer_notes = payload.get("reviewer_notes") or payload.get("notes") or ""
                reviewer_id = payload.get("reviewer_id") or "soc_analyst"

                try:
                    decision_enum = QuarantineDecision(decision_str)
                except ValueError:
                    self._send_json(400, {
                        "error": f"Invalid analyst decision '{decision_str}'.",
                        "code": "invalid_decision",
                        "allowed": [d.value for d in QuarantineDecision],
                    })
                    return

                target_status = QuarantineStatus.CLOSED
                if decision_enum == QuarantineDecision.APPROVE:
                    target_status = QuarantineStatus.APPROVED
                elif decision_enum == QuarantineDecision.REJECT:
                    target_status = QuarantineStatus.REJECTED
                elif decision_enum == QuarantineDecision.CONFIRM_MALICIOUS:
                    target_status = QuarantineStatus.BLOCKED
                elif decision_enum == QuarantineDecision.MARK_FALSE_POSITIVE:
                    target_status = QuarantineStatus.APPROVED
                elif decision_enum == QuarantineDecision.ESCALATE:
                    target_status = QuarantineStatus.UNDER_REVIEW

                try:
                    updated = get_global_quarantine_manager().transition_item(
                        item_id=item_id,
                        new_status=target_status,
                        reviewer_notes=reviewer_notes,
                        reviewer_id=reviewer_id,
                        decision=decision_enum,
                    )
                except KeyError as k_err:
                    self._send_json(404, {"error": str(k_err), "code": "item_not_found"})
                    return
                except ValueError as v_err:
                    self._send_json(409, {"error": str(v_err), "code": "invalid_state_transition"})
                    return

                self._send_json(200, {"item": updated.to_dict()})
                return

            # POST /api/soc/incidents
            if request_path == "/api/soc/incidents":
                title = payload.get("title") or "Manual Security Incident"
                summary = payload.get("summary") or "Created by analyst."
                severity = payload.get("severity", "medium")
                attack_family = payload.get("attack_family", "general")
                event_ids = payload.get("event_ids", [])
                actor = payload.get("actor") or "analyst"
                assigned_analyst = payload.get("assigned_analyst")

                inc = get_global_incident_manager().create_incident(
                    title=title,
                    summary=summary,
                    severity=severity,
                    attack_family=attack_family,
                    event_ids=event_ids,
                    actor=actor,
                    assigned_analyst=assigned_analyst,
                )
                self._send_json(201, {"incident": inc.to_dict()})
                return

            # POST /api/soc/incidents/<incident_id>/transition
            if request_path.startswith("/api/soc/incidents/") and request_path.endswith("/transition"):
                incident_id = request_path[len("/api/soc/incidents/") : -len("/transition")].strip("/")
                new_status = payload.get("status")
                if not new_status or not isinstance(new_status, str):
                    self._send_json(400, {"error": "Field 'status' is required.", "code": "missing_status"})
                    return
                actor = payload.get("actor") or "soc_analyst"
                transition_reason = payload.get("reason")

                try:
                    updated = get_global_incident_manager().transition_status(
                        incident_id=incident_id,
                        new_status=new_status.strip().upper(),
                        actor=actor,
                        reason=transition_reason,
                    )
                except KeyError as k_err:
                    self._send_json(404, {"error": str(k_err), "code": "incident_not_found"})
                    return
                except MissingJustificationError as j_err:
                    self._send_json(400, {"error": str(j_err), "code": "missing_justification"})
                    return
                except (InvalidTransitionError, ValueError) as v_err:
                    self._send_json(409, {"error": str(v_err), "code": "invalid_lifecycle_transition"})
                    return

                self._send_json(200, {"incident": updated.to_dict()})
                return"""
).replace("\n", "\r\n" if "\r\n" in text else "\n")

assert post_target in text, "post_target not found in web.py"
text = text.replace(post_target, post_replacement, 1)

with open("backend/web.py", "w", encoding="utf-8") as f:
    f.write(text)

print("backend/web.py successfully updated with SOC & Incident Response endpoints!")
