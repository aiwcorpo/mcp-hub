import { clientSnippets, endpointUrl } from './client-config';

describe('client configuration', () => {
  it('builds the aggregated and the per-server address', () => {
    expect(endpointUrl('https://mcp.corp.test', undefined)).toBe('https://mcp.corp.test/mcp');
    expect(endpointUrl('https://mcp.corp.test', 'sample')).toBe('https://mcp.corp.test/mcp/sample');
  });

  it('puts the address into every snippet and keeps the JSON valid', () => {
    const url = 'https://mcp.corp.test/mcp';
    const snippets = clientSnippets('hub', url, '');
    expect(snippets.map((s) => s.id)).toEqual([
      'claude-code',
      'claude-desktop',
      'json-mcp-servers',
      'vscode',
    ]);
    for (const s of snippets) {
      expect(s.text).toContain(url);
    }
    expect(snippets[0].text).toBe(`claude mcp add --transport http hub ${url}`);
    expect(JSON.parse(snippets[2].text)).toEqual({ mcpServers: { hub: { url } } });
    expect(JSON.parse(snippets[3].text)).toEqual({ servers: { hub: { type: 'http', url } } });
  });

  it('gives every client the public client id', () => {
    const url = 'https://mcp.corp.test/mcp';
    const snippets = clientSnippets('hub', url, 'mcp-hub-cli');
    expect(snippets[0].text).toBe(
      `claude mcp add --transport http --client-id mcp-hub-cli hub ${url}`,
    );
    expect(snippets[1].text).toBe(url);
    expect(snippets[1].where).toContain('mcp-hub-cli');
    expect(JSON.parse(snippets[2].text)).toEqual({
      mcpServers: { hub: { url, auth: { CLIENT_ID: 'mcp-hub-cli' } } },
    });
    expect(JSON.parse(snippets[3].text)).toEqual({
      servers: { hub: { type: 'http', url, oauth: { clientId: 'mcp-hub-cli' } } },
    });
  });
});
