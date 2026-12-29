import { detailPairs } from './calls-page';

describe('detailPairs', () => {
  it('lists nested objects as dotted keys and keeps other values as JSON', () => {
    expect(
      detailPairs({
        url: 'http://sample:8080/mcp',
        intermediary: { clientId: 'hub-dev', audience: '' },
        overridden: true,
        groups: ['a', 'b'],
      }),
    ).toEqual([
      { key: 'url', value: 'http://sample:8080/mcp' },
      { key: 'intermediary.clientId', value: 'hub-dev' },
      { key: 'intermediary.audience', value: '""' },
      { key: 'overridden', value: 'true' },
      { key: 'groups', value: '["a","b"]' },
    ]);
  });
});
