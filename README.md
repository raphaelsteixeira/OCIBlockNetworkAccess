# OCI Function - Network Access Changer

This OCI Function (Python) performs one change per invocation, based on the JSON payload:

- Update a route table (`update_route_table`)
- Update ingress rules in a Network Security Group (`update_nsg_ingress`)
- Update ingress rules in a Security List (`update_security_list_ingress`)
- Remove a specific rule from any of the above (using `action: "remove"`)

## Files

- `func.py`: Function handler and OCI SDK logic
- `func.yaml`: OCI Functions metadata
- `requirements.txt`: Python dependencies
- `payloads/*.json`: Example payloads

## How it works

The function expects a JSON payload containing an `operation` field.
It also supports an optional `action` field:

- `set` (default): replace target rule set (current behavior)
- `remove`: remove matching rule(s) only

Supported values:

- `update_route_table`
- `update_nsg_ingress`
- `update_security_list_ingress`

Only one operation is executed per request.

For `remove`, provide `matchRule` (or reuse the rule object itself).

## Deploy

1. Create/select an OCI Functions application.
2. Deploy:

```bash
fn -v deploy --app <your_app_name>
```

## Invoke

```bash
fn invoke <your_app_name> oci-network-changer < payloads/update_route_table.json
```

You can swap the payload file with:

- `payloads/update_nsg_ingress.json`
- `payloads/update_security_list_ingress.json`
- `payloads/remove_route_table_rule.json`
- `payloads/remove_nsg_ingress.json`
- `payloads/remove_security_list_ingress.json`

## Notes

- The function uses Resource Principals (`get_resource_principals_signer()`), so grant IAM permissions for VCN resources.
- For NSG updates, non-ingress NSG rules are preserved.
- For Security List updates, existing egress rules and tags are preserved.
