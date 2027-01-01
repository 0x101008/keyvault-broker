# Cursor, OpenCode, Copilot, and other MCP clients

Use the standard stdio entry below in the client MCP configuration. Some clients call the top-level key `mcpServers`, some use `servers`.

```json
{"mcpServers":{"keyvault":{"command":"python","args":["-m","keyvault.mcp"],"env":{"KEYVAULT_PATH":"/home/me/.keyvault/vault.json","KEYVAULT_PASSWORD":"${KEYVAULT_PASSWORD}"}}}}
```

Start the client from a shell that already contains `KEYVAULT_PASSWORD`, or use the client's OS secret/environment facility. Verify that the tool list contains no `get` or `reveal`. Copilot and other JSON-RPC MCP hosts can use the same command through their stdio adapter.
