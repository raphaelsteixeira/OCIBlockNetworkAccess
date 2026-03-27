import io
import json
import logging
from ipaddress import ip_network
from typing import Any, Dict, List, Optional

import oci
from fdk import response


logger = logging.getLogger()


def _require(data: Dict[str, Any], key: str) -> Any:
    if key not in data:
        raise ValueError(f"Missing required field: '{key}'")
    return data[key]


def _parse_ports(rule: Dict[str, Any]) -> Optional[oci.core.models.PortRange]:
    if "portMin" not in rule and "portMax" not in rule:
        return None
    return oci.core.models.PortRange(
        min=int(rule.get("portMin", rule.get("portMax"))),
        max=int(rule.get("portMax", rule.get("portMin"))),
    )


def _get_port_range_values(options_obj: Any) -> (Optional[int], Optional[int]):
    if not options_obj or not getattr(options_obj, "destination_port_range", None):
        return None, None
    pr = options_obj.destination_port_range
    return getattr(pr, "min", None), getattr(pr, "max", None)


def _route_rule_matches(rule_obj: Any, matcher: Dict[str, Any]) -> bool:
    checks = {
        "destination": getattr(rule_obj, "destination", None),
        "destinationType": getattr(rule_obj, "destination_type", None),
        "networkEntityId": getattr(rule_obj, "network_entity_id", None),
        "routeType": getattr(rule_obj, "route_type", None),
        "description": getattr(rule_obj, "description", None),
    }
    for key, value in matcher.items():
        if key in checks and checks[key] != value:
            return False
    return True


def _ingress_rule_matches(rule_obj: Any, matcher: Dict[str, Any]) -> bool:
    tcp_min, tcp_max = _get_port_range_values(getattr(rule_obj, "tcp_options", None))
    udp_min, udp_max = _get_port_range_values(getattr(rule_obj, "udp_options", None))

    checks = {
        "source": getattr(rule_obj, "source", None),
        "sourceType": getattr(rule_obj, "source_type", None),
        "protocol": str(getattr(rule_obj, "protocol", "")),
        "isStateless": bool(getattr(rule_obj, "is_stateless", False)),
        "description": getattr(rule_obj, "description", None),
        "portMin": tcp_min if tcp_min is not None else udp_min,
        "portMax": tcp_max if tcp_max is not None else udp_max,
    }

    for key, value in matcher.items():
        if key in checks:
            expected = str(value) if key == "protocol" else value
            if checks[key] != expected:
                return False
    return True


def _to_nsg_ingress_security_rule(
    ingress_rule: oci.core.models.IngressSecurityRule,
) -> oci.core.models.SecurityRule:
    return oci.core.models.SecurityRule(
        direction="INGRESS",
        protocol=ingress_rule.protocol,
        source=ingress_rule.source,
        source_type=ingress_rule.source_type,
        description=ingress_rule.description,
        is_stateless=ingress_rule.is_stateless,
        tcp_options=ingress_rule.tcp_options,
        udp_options=ingress_rule.udp_options,
    )


def _is_nsg_ingress(rule_obj: Any) -> bool:
    direction = getattr(rule_obj, "direction", None)
    return direction == "INGRESS"


def _build_ingress_rule(rule: Dict[str, Any]) -> oci.core.models.IngressSecurityRule:
    source = _require(rule, "source")
    ip_network(source)  # Validates CIDR

    protocol = str(_require(rule, "protocol"))
    description = rule.get("description")
    src_type = rule.get("sourceType", "CIDR_BLOCK")
    stateless = bool(rule.get("isStateless", False))

    tcp_options = None
    udp_options = None

    if protocol == "6":
        tcp_options = oci.core.models.TcpOptions(
            destination_port_range=_parse_ports(rule)
        )
    elif protocol == "17":
        udp_options = oci.core.models.UdpOptions(
            destination_port_range=_parse_ports(rule)
        )

    return oci.core.models.IngressSecurityRule(
        protocol=protocol,
        source=source,
        source_type=src_type,
        is_stateless=stateless,
        description=description,
        tcp_options=tcp_options,
        udp_options=udp_options,
    )


def _update_route_table(client: oci.core.VirtualNetworkClient, payload: Dict[str, Any]) -> Dict[str, Any]:
    route_table_id = _require(payload, "routeTableId")
    action = payload.get("action", "set")
    if action not in ("set", "remove"):
        raise ValueError("For route table, 'action' must be 'set' or 'remove'")

    if action == "set":
        route_rules_in = _require(payload, "routeRules")
        if not isinstance(route_rules_in, list) or len(route_rules_in) == 0:
            raise ValueError("'routeRules' must be a non-empty array")

        route_rules: List[oci.core.models.RouteRule] = []
        for rule in route_rules_in:
            route_rules.append(
                oci.core.models.RouteRule(
                    destination=_require(rule, "destination"),
                    destination_type=rule.get("destinationType", "CIDR_BLOCK"),
                    network_entity_id=_require(rule, "networkEntityId"),
                    description=rule.get("description"),
                    route_type=rule.get("routeType"),
                )
            )
        details = oci.core.models.UpdateRouteTableDetails(route_rules=route_rules)
        client.update_route_table(route_table_id=route_table_id, update_route_table_details=details)
        return {
            "result": "route_table_updated",
            "action": action,
            "routeTableId": route_table_id,
            "rulesCount": len(route_rules),
        }

    matcher = payload.get("matchRule") or payload.get("routeRule")
    if not matcher:
        raise ValueError("For route table remove, provide 'matchRule' (or 'routeRule') fields to identify the rule")

    rt = client.get_route_table(route_table_id=route_table_id).data
    existing_rules = rt.route_rules or []
    remaining_rules = [r for r in existing_rules if not _route_rule_matches(r, matcher)]
    removed_count = len(existing_rules) - len(remaining_rules)
    if removed_count == 0:
        return {
            "result": "route_table_no_change",
            "action": action,
            "routeTableId": route_table_id,
            "removedCount": 0,
        }

    details = oci.core.models.UpdateRouteTableDetails(route_rules=remaining_rules)
    client.update_route_table(route_table_id=route_table_id, update_route_table_details=details)
    return {
        "result": "route_table_updated",
        "action": action,
        "routeTableId": route_table_id,
        "removedCount": removed_count,
        "rulesCount": len(remaining_rules),
    }


def _update_nsg_ingress(client: oci.core.VirtualNetworkClient, payload: Dict[str, Any]) -> Dict[str, Any]:
    nsg_id = _require(payload, "networkSecurityGroupId")
    action = payload.get("action", "set")
    if action not in ("set", "remove"):
        raise ValueError("For NSG, 'action' must be 'set' or 'remove'")

    nsg = client.get_network_security_group(network_security_group_id=nsg_id).data
    existing_rules = nsg.security_rules or []
    non_ingress_rules = [r for r in existing_rules if not _is_nsg_ingress(r)]
    existing_ingress_rules = [r for r in existing_rules if _is_nsg_ingress(r)]

    if action == "set":
        rule = _require(payload, "ingressRule")
        ingress_rule = _build_ingress_rule(rule)
        final_rules = non_ingress_rules + [_to_nsg_ingress_security_rule(ingress_rule)]
        update_details = oci.core.models.UpdateNetworkSecurityGroupSecurityRulesDetails(
            security_rules=final_rules
        )
        client.update_network_security_group_security_rules(
            network_security_group_id=nsg_id,
            update_network_security_group_security_rules_details=update_details,
        )
        return {"result": "nsg_ingress_updated", "action": action, "networkSecurityGroupId": nsg_id}

    matcher = payload.get("matchRule") or payload.get("ingressRule")
    if not matcher:
        raise ValueError("For NSG remove, provide 'matchRule' (or 'ingressRule') fields to identify the rule")

    kept_ingress = [r for r in existing_ingress_rules if not _ingress_rule_matches(r, matcher)]
    removed_count = len(existing_ingress_rules) - len(kept_ingress)
    if removed_count == 0:
        return {
            "result": "nsg_no_change",
            "action": action,
            "networkSecurityGroupId": nsg_id,
            "removedCount": 0,
        }

    final_rules = non_ingress_rules + kept_ingress
    update_details = oci.core.models.UpdateNetworkSecurityGroupSecurityRulesDetails(security_rules=final_rules)
    client.update_network_security_group_security_rules(
        network_security_group_id=nsg_id,
        update_network_security_group_security_rules_details=update_details,
    )
    return {
        "result": "nsg_ingress_updated",
        "action": action,
        "networkSecurityGroupId": nsg_id,
        "removedCount": removed_count,
    }


def _update_security_list_ingress(client: oci.core.VirtualNetworkClient, payload: Dict[str, Any]) -> Dict[str, Any]:
    security_list_id = _require(payload, "securityListId")
    action = payload.get("action", "set")
    if action not in ("set", "remove"):
        raise ValueError("For security list, 'action' must be 'set' or 'remove'")

    sl = client.get_security_list(security_list_id=security_list_id).data
    existing_ingress = sl.ingress_security_rules or []

    if action == "set":
        rule = _require(payload, "ingressRule")
        ingress_rule = _build_ingress_rule(rule)
        new_ingress_rules = [ingress_rule]
        details = oci.core.models.UpdateSecurityListDetails(
            display_name=sl.display_name,
            egress_security_rules=sl.egress_security_rules,
            ingress_security_rules=new_ingress_rules,
            defined_tags=sl.defined_tags,
            freeform_tags=sl.freeform_tags,
        )
        client.update_security_list(
            security_list_id=security_list_id,
            update_security_list_details=details,
        )
        return {
            "result": "security_list_ingress_updated",
            "action": action,
            "securityListId": security_list_id,
        }

    matcher = payload.get("matchRule") or payload.get("ingressRule")
    if not matcher:
        raise ValueError(
            "For security list remove, provide 'matchRule' (or 'ingressRule') fields to identify the rule"
        )
    new_ingress_rules = [r for r in existing_ingress if not _ingress_rule_matches(r, matcher)]
    removed_count = len(existing_ingress) - len(new_ingress_rules)
    if removed_count == 0:
        return {
            "result": "security_list_no_change",
            "action": action,
            "securityListId": security_list_id,
            "removedCount": 0,
        }

    details = oci.core.models.UpdateSecurityListDetails(
        display_name=sl.display_name,
        egress_security_rules=sl.egress_security_rules,
        ingress_security_rules=new_ingress_rules,
        defined_tags=sl.defined_tags,
        freeform_tags=sl.freeform_tags,
    )
    client.update_security_list(
        security_list_id=security_list_id,
        update_security_list_details=details,
    )
    return {
        "result": "security_list_ingress_updated",
        "action": action,
        "securityListId": security_list_id,
        "removedCount": removed_count,
    }


def handler(ctx, data: io.BytesIO = None):
    try:
        body = {}
        if data:
            raw = data.getvalue()
            if raw:
                body = json.loads(raw.decode("utf-8"))

        operation = _require(body, "operation")

        signer = oci.auth.signers.get_resource_principals_signer()
        client = oci.core.VirtualNetworkClient({}, signer=signer)

        if operation == "update_route_table":
            out = _update_route_table(client, body)
        elif operation == "update_nsg_ingress":
            out = _update_nsg_ingress(client, body)
        elif operation == "update_security_list_ingress":
            out = _update_security_list_ingress(client, body)
        else:
            raise ValueError(
                "Invalid operation. Use one of: "
                "'update_route_table', 'update_nsg_ingress', 'update_security_list_ingress'"
            )

        return response.Response(
            ctx,
            response_data=json.dumps({"status": "ok", "data": out}),
            headers={"Content-Type": "application/json"},
            status_code=200,
        )
    except Exception as ex:
        logger.exception("Function failed")
        return response.Response(
            ctx,
            response_data=json.dumps({"status": "error", "message": str(ex)}),
            headers={"Content-Type": "application/json"},
            status_code=400,
        )
