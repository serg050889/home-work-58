import { generatePasswordHash } from './generatePasswordHash.js';

export async function verifyPassword(
    inputPassword,
    storedHash,
    salt,
    iterations = 10000,
    keylen = 64,
    digest = 'SHA-512'
) {
    const hashToCheck = await generatePasswordHash(inputPassword, salt, iterations, keylen, digest);
    return hashToCheck === storedHash;
}