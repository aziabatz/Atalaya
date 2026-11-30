export interface HostKey {
  line: string;
  type: string;
  fingerprint: string;
}

export interface HostLocation {
  name: string;
  address: string;
  port: number;
}

export interface HostConnection extends HostLocation {
  user: string;
}

const SSH_USER_PATTERN = /^[a-z_][a-z0-9_.-]{0,31}$/;
const FINGERPRINT_PATTERN = /SHA256:[A-Za-z0-9+/]+/g;

export function isValidUser(user: string): boolean {
  return SSH_USER_PATTERN.test(user);
}

export function isValidLocation(location: HostLocation): boolean {
  const hasName = location.name.trim() !== '';
  const hasAddress = location.address.trim() !== '';
  const validPort = location.port >= 1 && location.port <= 65535;
  return hasName && hasAddress && validPort;
}

export function isValidConnection(connection: HostConnection): boolean {
  return isValidLocation(connection) && isValidUser(connection.user);
}

export function fingerprintsIn(text: string): string[] {
  return text.match(FINGERPRINT_PATTERN) ?? [];
}

export function preferredFingerprint(keys: HostKey[]): string | null {
  const ed25519Key = keys.find((key) => key.type === 'ssh-ed25519');
  const preferredKey = ed25519Key ?? keys[0];
  return preferredKey ? preferredKey.fingerprint : null;
}
