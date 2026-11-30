export interface HostKey {
  line: string;
  type: string;
  fingerprint: string;
}

export interface HostConnection {
  name: string;
  address: string;
  port: number;
  user: string;
}

const SSH_USER_PATTERN = /^[a-z_][a-z0-9_.-]{0,31}$/;

export function isValidConnection(connection: HostConnection): boolean {
  const hasName = connection.name.trim() !== '';
  const hasAddress = connection.address.trim() !== '';
  const validUser = SSH_USER_PATTERN.test(connection.user);
  const validPort = connection.port >= 1 && connection.port <= 65535;
  return hasName && hasAddress && validUser && validPort;
}

export function preferredFingerprint(keys: HostKey[]): string | null {
  const ed25519Key = keys.find((key) => key.type === 'ssh-ed25519');
  const preferredKey = ed25519Key ?? keys[0];
  return preferredKey ? preferredKey.fingerprint : null;
}
