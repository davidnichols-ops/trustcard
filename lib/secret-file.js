// Read a secret or private-key file without following symlinks, and only when
// the file is a regular file that other users cannot read or write.
// Errors name the problem and never include file contents.
import { closeSync, fstatSync, lstatSync, openSync, readFileSync, constants } from "node:fs";

export function readProtectedFile(path) {
  if (typeof path !== "string" || path.length === 0 || path === "-") {
    throw new Error("secret file path is required");
  }
  let looked;
  try {
    looked = lstatSync(path);
  } catch {
    throw new Error("cannot read secret file");
  }
  if (looked.isSymbolicLink()) throw new Error("secret file must not be a symlink");

  const flags = constants.O_RDONLY | (constants.O_NOFOLLOW ?? 0);
  let fd;
  try {
    fd = openSync(path, flags);
  } catch {
    throw new Error("cannot read secret file");
  }
  try {
    const stat = fstatSync(fd);
    if (!stat.isFile()) throw new Error("secret file must be a regular file");
    if (process.platform !== "win32") {
      if ((stat.mode & 0o077) !== 0) {
        throw new Error("secret file must not be readable or writable by group or others");
      }
      if (typeof process.getuid === "function" && stat.uid !== process.getuid()) {
        throw new Error("secret file must be owned by the current user");
      }
    }
    return readFileSync(fd);
  } finally {
    closeSync(fd);
  }
}

export function readProtectedSecret(path) {
  const secret = readProtectedFile(path).toString("utf8").trim();
  if (!secret) throw new Error("secret file is empty");
  return secret;
}
