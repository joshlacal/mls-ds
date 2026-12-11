# Request authentication in the delivery service

Use the caller and endpoint to select the authentication path. Account calls, peer relays and public queries have different credentials. The [route reference](../README.md#routes) lists each method and the conditions under which it runs.

## Account calls

For a protected chat request, the client obtains a PDS-issued service-auth JWT for its home delivery service and the requested method. The server verifies the signature, issuer, audience, validity window and method binding (`lxm`). The token’s unique identifier (`jti`) supports replay detection. Then the endpoint checks the device proof or other admission required for that operation. The admission rules for a device-signed read differ from those for account inventory.

The public invite-link preview accepts an unauthenticated query. The event subscription uses a one-use ticket obtained through the authenticated `getSubscriptionTicket` procedure. [Chat handlers](handlers/chat) · [Service-auth verifier](auth.rs)

## Peer calls

A remote delivery service authenticates as its own service identity. The federation path verifies that identity and applies endpoint-specific caller and peer policy before acting on a relay. Group relays authenticate the sending home independently of the device signature on the embedded client operation. See the [federation and peer policy](../../SELF_HOSTING.md#3-federation-and-peer-policy).

## Diagnose a refused request

Check which endpoint handled the request, the destination service identity and the method authorized by the token. For device-scoped reads, check the enrolled device and signed query. For a peer call, check the configured federation mode and peer policy. The service tracks per-IP, account and peer quotas separately. A throttled request returns `429`. [Rate limits](../RATE_LIMITING.md) · [Client route tests](../tests/chat_protocol_route_inventory.rs)
