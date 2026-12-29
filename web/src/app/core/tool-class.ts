import { Server, ToolClass } from '../api/generated';

export const TOOL_CLASSES: readonly ToolClass[] = ['read', 'write', 'destructive'];

export function classLabel(value: string): string {
  switch (value) {
    case 'read':
      return $localize`:@@class.read:Read`;
    case 'write':
      return $localize`:@@class.write:Write`;
    case 'destructive':
      return $localize`:@@class.destructive:Destructive`;
    default:
      return value;
  }
}

export function classHint(value: ToolClass): string {
  switch (value) {
    case 'read':
      return $localize`:@@class.readHint:Only reads data.`;
    case 'write':
      return $localize`:@@class.writeHint:Changes data but does not destroy it.`;
    default:
      return $localize`:@@class.destructiveHint:Can delete or overwrite data, or says nothing about it.`;
  }
}

export function roleLabel(role: Server.RoleEnum): string {
  return role === 'none' ? $localize`:@@role.none:No access` : classLabel(role);
}

export function credentialLabel(kind: Server.CredentialKindEnum): string {
  switch (kind) {
    case 'pat':
      return $localize`:@@credential.pat:Personal access token`;
    case 'oauth':
      return 'OAuth';
    default:
      return $localize`:@@credential.none:None`;
  }
}
