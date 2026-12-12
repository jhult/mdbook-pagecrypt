// The derived key is stored per book, keyed by the encryption salt, so that
// separate books served from the same origin do not overwrite each other.
function storageKey(salt) {
    let id = 'pagecrypt:'
    for (const byte of new Uint8Array(salt)) {
        id += byte.toString(16).padStart(2, '0')
    }
    return id
}

// How long a reader's "remember me" choice lasts.
const REMEMBER_MS = 7 * 24 * 60 * 60 * 1000

// Returns true only when the key is stored as a remembered key, so callers do
// not offer a forget control for a key that was never persisted.
function saveKey(salt, keyData, remember, ttlMs) {
    const key = storageKey(salt)
    if (!remember) {
        // Declining to remember must cancel a previously remembered key.
        try {
            localStorage.removeItem(key)
        } catch {}
    }
    if (!ttlMs) ttlMs = REMEMBER_MS
    try {
        if (remember) {
            // The expiry is the lifetime of the reader's choice, not a
            // security boundary: the key stays valid until the entry is
            // removed.
            const expires = Date.now() + ttlMs
            localStorage.setItem(key, JSON.stringify({ key: keyData, expires }))
        } else {
            sessionStorage.setItem(key, JSON.stringify({ key: keyData }))
        }
    } catch (e) {
        // Storage can be unavailable (private mode, quota, disabled cookies).
        console.warn('Unable to save password', e)
        return false
    }
    return remember
}

function loadFrom(storage, key, checkExpiry) {
    try {
        const stored = storage.getItem(key)
        if (!stored) return null
        const entry = JSON.parse(stored)
        if (entry && entry.key && (!checkExpiry || typeof entry.expires === 'number')) {
            if (!checkExpiry || Date.now() <= entry.expires) {
                return entry
            }
        }
        storage.removeItem(key)
    } catch {
        try {
            storage.removeItem(key)
        } catch {}
    }
    return null
}

function loadKey(salt, allowRemembered) {
    const key = storageKey(salt)
    if (allowRemembered !== false) {
        try {
            const remembered = loadFrom(localStorage, key, true)
            if (remembered) {
                return { key: remembered.key, remembered: true }
            }
        } catch {}
    }
    try {
        const session = loadFrom(sessionStorage, key, false)
        if (session) {
            return { key: session.key, remembered: false }
        }
    } catch {}
    return null
}

function clearKey(salt) {
    const key = storageKey(salt)
    try {
        localStorage.removeItem(key)
    } catch {}
    try {
        sessionStorage.removeItem(key)
    } catch {}
}
