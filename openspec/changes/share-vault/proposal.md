## Why

Users want to share items with family or a team. In Bitwarden, sharing is done through Organizations and Collections, and Send covers one-off sharing. VaultPass can already read org items (`org-vault-items`, `org-collections`) but cannot share.

## What Changes

- Share an item: move a personal cipher into an organization and its collections (`PUT /ciphers/{id}/share`). The cipher is re-encrypted with the org key from `org-key-crypto`.
- Collection management for managers: create a collection, rename it and assign members (when the role allows).
- Membership view: list org members and their roles. Inviting is optional because it needs admin rights.
- Bitwarden Send, text only first: create a link that expires and has a view limit. The key stays in the URL fragment, following the Send spec.
- **Not done:** a custom "shared vault" format of our own. Sharing stays interoperable with official clients.

## Capabilities

### New Capabilities
- `item-share-to-org`
- `bitwarden-send`

### Modified Capabilities
- `org-collections`: write operations

## Impact

- Data: new endpoints in `VaultPass/Data/Network`; re-encryption with the org key in the crypto service.
- Presentation: a "Share…" action in the detail toolbar and a collection picker sheet.
