export interface ConfigSnippet {
  id: string;
  title: string;
  where: string;
  text: string;
}

/** Client configuration for one MCP endpoint. The names follow the documentation of each client. */
export function clientSnippets(name: string, url: string): ConfigSnippet[] {
  const json = (value: unknown) => JSON.stringify(value, null, 2);
  return [
    {
      id: 'claude-code',
      title: 'Claude Code',
      where: $localize`:@@setup.whereClaudeCode:Run once in a terminal`,
      text: `claude mcp add --transport http ${name} ${url}`,
    },
    {
      id: 'claude-desktop',
      title: 'Claude Desktop',
      where: $localize`:@@setup.whereClaudeDesktop:Settings > Connectors > Add custom connector, paste this address`,
      text: url,
    },
    {
      id: 'json-mcp-servers',
      title: 'Cursor',
      where: $localize`:@@setup.whereCursor:mcpServers section of the client configuration file`,
      text: json({ mcpServers: { [name]: { url } } }),
    },
    {
      id: 'vscode',
      title: 'VS Code',
      where: $localize`:@@setup.whereVscode:Paste into the .vscode/mcp.json file`,
      text: json({ servers: { [name]: { type: 'http', url } } }),
    },
  ];
}

export function endpointUrl(origin: string, serverId?: string): string {
  return serverId ? `${origin}/mcp/${serverId}` : `${origin}/mcp`;
}
