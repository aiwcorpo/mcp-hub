export interface ConfigSnippet {
  id: string;
  title: string;
  where: string;
  text: string;
}

/**
 * Client configuration for one MCP endpoint. The names follow the documentation of each client. clientId is the public
 * client the user signs in with; the hub does not register clients dynamically, so every client has to be given it.
 * Empty leaves it out, for a hub without an identity provider.
 */
export function clientSnippets(name: string, url: string, clientId: string): ConfigSnippet[] {
  const json = (value: unknown) => JSON.stringify(value, null, 2);
  const desktopWhere = clientId
    ? $localize`:@@setup.whereClaudeDesktopClientId:Settings > Connectors > Add custom connector, paste this address and enter ${clientId}:clientId: as OAuth Client ID under Advanced settings. Claude Desktop connects from Anthropic's cloud, so the hub has to be reachable from the internet.`
    : $localize`:@@setup.whereClaudeDesktop:Settings > Connectors > Add custom connector, paste this address`;
  return [
    {
      id: 'claude-code',
      title: 'Claude Code',
      where: $localize`:@@setup.whereClaudeCode:Run once in a terminal`,
      text: clientId
        ? `claude mcp add --transport http --client-id ${clientId} ${name} ${url}`
        : `claude mcp add --transport http ${name} ${url}`,
    },
    {
      id: 'claude-desktop',
      title: 'Claude Desktop',
      where: desktopWhere,
      text: url,
    },
    {
      id: 'json-mcp-servers',
      title: 'Cursor',
      where: $localize`:@@setup.whereCursor:mcpServers section of the client configuration file`,
      text: json({
        mcpServers: { [name]: clientId ? { url, auth: { CLIENT_ID: clientId } } : { url } },
      }),
    },
    {
      id: 'vscode',
      title: 'VS Code',
      where: $localize`:@@setup.whereVscode:Paste into the .vscode/mcp.json file`,
      text: json({
        servers: {
          [name]: clientId ? { type: 'http', url, oauth: { clientId } } : { type: 'http', url },
        },
      }),
    },
  ];
}

export function endpointUrl(origin: string, serverId?: string): string {
  return serverId ? `${origin}/mcp/${serverId}` : `${origin}/mcp`;
}
