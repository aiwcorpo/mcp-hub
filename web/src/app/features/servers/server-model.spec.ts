import { emptyForm, formFromServer, toCreate, toUpdate, validate } from './server-model';

function valid() {
  const f = emptyForm();
  f.id = 'sample';
  f.displayName = 'Sample';
  f.url = 'https://sample.test/mcp';
  return f;
}

describe('server form model', () => {
  it('accepts a PAT server', () => {
    expect(validate(valid(), true)).toBe('');
  });

  it('rejects an id the group names cannot be built from', () => {
    for (const id of ['', 'A', 'a', '-ab', 'has space', 'x'.repeat(32)]) {
      const f = valid();
      f.id = id;
      expect(validate(f, true), id).not.toBe('');
    }
  });

  it('does not check the id of an existing server', () => {
    const f = valid();
    f.id = 'x';
    expect(validate(f, false)).toBe('');
  });

  it('needs both OAuth endpoints or neither', () => {
    const f = valid();
    f.credentialKind = 'oauth';
    f.oauth.clientId = 'hub';
    f.oauth.tokenUrl = 'https://idp.test/token';
    expect(validate(f, true)).toContain('both OAuth endpoints');
    f.oauth.authorizationUrl = 'https://idp.test/auth';
    expect(validate(f, true)).toBe('');
  });

  it('refuses an issuer with a query or fragment', () => {
    const f = valid();
    f.credentialKind = 'oauth';
    f.oauth.clientId = 'hub';
    f.oauth.issuer = 'https://idp.test/?tenant=1';
    expect(validate(f, true)).toContain('issuer');
    f.oauth.issuer = 'https://idp.test/realms/corp';
    expect(validate(f, true)).toBe('');
  });

  it('accepts an http issuer only when the hub allows plain HTTP', () => {
    const f = valid();
    f.credentialKind = 'oauth';
    f.oauth.clientId = 'hub';
    f.oauth.issuer = 'http://idp.test/realms/corp';
    expect(validate(f, true)).toContain('issuer');
    expect(validate(f, true, true)).toBe('');
  });

  it('sends the issuer and the iss flag when they are set', () => {
    const f = valid();
    f.credentialKind = 'oauth';
    f.oauth.clientId = 'hub';
    f.oauth.issuer = ' https://idp.test ';
    f.oauth.issParameterSupported = true;
    expect(toCreate(f).oauth).toMatchObject({
      issuer: 'https://idp.test',
      issParameterSupported: true,
    });
  });

  it('refuses no credential without an intermediary', () => {
    const f = valid();
    f.credentialKind = 'none';
    expect(validate(f, true)).toContain('intermediary');
    f.useIntermediary = true;
    f.intermediary.tokenUrl = 'https://kong.test/token';
    f.intermediary.clientId = 'hub';
    expect(validate(f, true)).toBe('');
    f.useIntermediary = false;
    expect(validate(f, true, true)).toBe('');
  });

  it('leaves empty optional fields and secrets out of the request', () => {
    const f = valid();
    f.credentialKind = 'oauth';
    f.oauth.clientId = ' hub ';
    const body = toCreate(f);
    expect(body.oauth).toEqual({
      clientId: 'hub',
      authorizationUrl: undefined,
      tokenUrl: undefined,
      clientSecret: undefined,
      publicClient: undefined,
      scope: undefined,
      resource: undefined,
      issuer: undefined,
      issParameterSupported: undefined,
    });
    expect(body.intermediary).toBeUndefined();
  });

  it('drops the OAuth block when the kind is not oauth', () => {
    const f = valid();
    f.oauth.clientId = 'left-over';
    expect(toCreate(f).oauth).toBeUndefined();
  });

  it('keeps the id on update and omits the intermediary only when it is switched off', () => {
    const f = valid();
    expect(toUpdate(f).intermediary).toBeUndefined();
    f.useIntermediary = true;
    f.intermediary = {
      tokenUrl: 'https://kong.test/token',
      clientId: 'hub',
      clientSecret: '',
      scope: '',
      audience: 'mcp',
    };
    const body = toUpdate(f);
    expect(body.id).toBe('sample');
    expect(body.intermediary).toEqual({
      tokenUrl: 'https://kong.test/token',
      clientId: 'hub',
      clientSecret: undefined,
      scope: undefined,
      audience: 'mcp',
    });
  });

  it('fills the form from a server without any secret', () => {
    const f = formFromServer({
      id: 'sample',
      displayName: 'Sample',
      url: 'https://sample.test/mcp',
      credentialKind: 'oauth',
      createdBy: 'a',
      createdAt: '',
      updatedAt: '',
      role: 'read',
      connected: false,
      oauth: {
        authorizationUrl: 'https://i/a',
        tokenUrl: 'https://i/t',
        clientId: 'hub',
        scope: 's',
        resource: '',
        issuer: 'https://i',
        issParameterSupported: true,
        redirectUri: 'https://h/oauth/callback/sample',
      },
      intermediary: { tokenUrl: 'https://k/t', clientId: 'k', scope: '', audience: '' },
    });
    expect(f.oauth.clientId).toBe('hub');
    expect(f.oauth.clientSecret).toBe('');
    expect(f.oauth.issuer).toBe('https://i');
    expect(f.oauth.issParameterSupported).toBe(true);
    expect(f.useIntermediary).toBe(true);
    expect(f.intermediary.clientSecret).toBe('');
  });
});
