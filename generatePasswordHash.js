export async function generatePasswordHash(
    password,
    salt,
    iterations = 10000,
    keylen = 64,
    digest = 'SHA-512'
) {
    const enc = new TextEncoder();
    const passwordData = enc.encode(password);
    const saltData = enc.encode(salt);

    const key = await crypto.subtle.importKey('raw', passwordData, 'PBKDF2', false, ['deriveBits']);
    const derivedBits = await crypto.subtle.deriveBits(
        { name: 'PBKDF2', salt: saltData, iterations, hash: digest },
        key,
        keylen * 8
    );

    const hashArray = Array.from(new Uint8Array(derivedBits));
    return hashArray.map(b => b.toString(16).padStart(2, '0')).join('');
}