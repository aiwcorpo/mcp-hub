import {
  IntermediaryInput,
  OAuthInput,
  Server,
  ServerCreate,
  ServerUpdate,
} from '../../api/generated';

export const SERVER_ID_PATTERN = /^[a-z0-9][a-z0-9-]{1,30}$/;

export interface OAuthForm {
  authorizationUrl: string;
  tokenUrl: string;
  clientId: string;
  clientSecret: string;
  publicClient: boolean;
  scope: string;
  resource: string;
  issuer: string;
  issParameterSupported: boolean;
}

export interface IntermediaryForm {
  tokenUrl: string;
  clientId: string;
  clientSecret: string;
  scope: string;
  audience: string;
}

export interface ServerForm {
  id: string;
  displayName: string;
  url: string;
  credentialKind: Server.CredentialKindEnum;
  oauth: OAuthForm;
  useIntermediary: boolean;
  intermediary: IntermediaryForm;
}

export function emptyForm(): ServerForm {
  return {
    id: '',
    displayName: '',
    url: '',
    credentialKind: 'pat',
    oauth: {
      authorizationUrl: '',
      tokenUrl: '',
      clientId: '',
      clientSecret: '',
      publicClient: false,
      scope: '',
      resource: '',
      issuer: '',
      issParameterSupported: false,
    },
    useIntermediary: false,
    intermediary: { tokenUrl: '', clientId: '', clientSecret: '', scope: '', audience: '' },
  };
}

/** Secrets are never returned by the API, so the form starts with them empty. */
export function formFromServer(server: Server): ServerForm {
  const form = emptyForm();
  form.id = server.id;
  form.displayName = server.displayName;
  form.url = server.url;
  form.credentialKind = server.credentialKind;
  if (server.oauth) {
    form.oauth = { ...form.oauth, ...server.oauth };
  }
  if (server.intermediary) {
    form.useIntermediary = true;
    form.intermediary = { ...form.intermediary, ...server.intermediary };
  }
  return form;
}

function optional(value: string): string | undefined {
  const trimmed = value.trim();
  return trimmed === '' ? undefined : trimmed;
}

function oauthInput(form: OAuthForm): OAuthInput {
  return {
    clientId: form.clientId.trim(),
    authorizationUrl: optional(form.authorizationUrl),
    tokenUrl: optional(form.tokenUrl),
    clientSecret: form.clientSecret === '' ? undefined : form.clientSecret,
    publicClient: form.publicClient ? true : undefined,
    scope: optional(form.scope),
    resource: optional(form.resource),
    issuer: optional(form.issuer),
    issParameterSupported: form.issParameterSupported ? true : undefined,
  };
}

function intermediaryInput(form: IntermediaryForm): IntermediaryInput {
  return {
    tokenUrl: form.tokenUrl.trim(),
    clientId: form.clientId.trim(),
    clientSecret: form.clientSecret === '' ? undefined : form.clientSecret,
    scope: optional(form.scope),
    audience: optional(form.audience),
  };
}

export function toCreate(form: ServerForm): ServerCreate {
  return {
    id: form.id.trim(),
    displayName: form.displayName.trim(),
    url: form.url.trim(),
    credentialKind: form.credentialKind,
    oauth: form.credentialKind === 'oauth' ? oauthInput(form.oauth) : undefined,
    intermediary: form.useIntermediary ? intermediaryInput(form.intermediary) : undefined,
  };
}

/** An omitted intermediary removes it on the server, so it is left out only when the box is unticked. */
export function toUpdate(form: ServerForm): ServerUpdate {
  const { id: _id, ...rest } = toCreate(form);
  return { ...rest, id: form.id };
}

/** The first problem the form has before it is sent, or an empty string. */
export function validate(form: ServerForm, creating: boolean, allowPlainHttp = false): string {
  if (creating && !SERVER_ID_PATTERN.test(form.id.trim())) {
    return $localize`:@@form.errId:The id is 2 to 31 characters: lower-case letters, digits and hyphens, starting with a letter or digit.`;
  }
  if (form.displayName.trim() === '') {
    return $localize`:@@form.errName:Give the server a name.`;
  }
  if (!/^https?:\/\/\S+$/.test(form.url.trim())) {
    return $localize`:@@form.errUrl:The URL must start with https:// (or http:// when the hub allows plain HTTP).`;
  }
  if (form.credentialKind === 'oauth') {
    const o = form.oauth;
    if (o.clientId.trim() === '') {
      return $localize`:@@form.errOauthClient:OAuth needs a client id.`;
    }
    if ((o.authorizationUrl.trim() === '') !== (o.tokenUrl.trim() === '')) {
      return $localize`:@@form.errOauthEndpoints:Give both OAuth endpoints or neither: the hub then discovers them.`;
    }
    const issuerScheme = allowPlainHttp ? /^https?:\/\/[^\s?#]+$/ : /^https:\/\/[^\s?#]+$/;
    if (o.issuer.trim() !== '' && !issuerScheme.test(o.issuer.trim())) {
      return $localize`:@@form.errOauthIssuer:The issuer must be a URL without query or fragment, or empty.`;
    }
  }
  if (form.credentialKind === 'none' && !form.useIntermediary && !allowPlainHttp) {
    return $localize`:@@form.errNone:A server without user credentials needs an intermediary, unless the hub allows plain HTTP servers.`;
  }
  if (form.useIntermediary) {
    const i = form.intermediary;
    if (i.tokenUrl.trim() === '' || i.clientId.trim() === '') {
      return $localize`:@@form.errIntermediary:The intermediary needs a token URL and a client id.`;
    }
  }
  return '';
}
