// IndexedDB-backed response cache. Keeps large provider payloads out of
// chrome.storage.local; falls back to storage.local in store.js if unavailable.

const DB_NAME = 'chuckcrombo-cache';
const STORE_NAME = 'responses';
const DB_VERSION = 1;

let dbPromise = null;

function openDatabase() {
  if (dbPromise) return dbPromise;
  dbPromise = new Promise((resolve, reject) => {
    if (typeof indexedDB === 'undefined') {
      reject(new Error('IndexedDB unavailable'));
      return;
    }
    const request = indexedDB.open(DB_NAME, DB_VERSION);
    request.onupgradeneeded = () => {
      const db = request.result;
      if (!db.objectStoreNames.contains(STORE_NAME)) db.createObjectStore(STORE_NAME);
    };
    request.onsuccess = () => resolve(request.result);
    request.onerror = () => reject(request.error || new Error('IndexedDB open failed'));
    request.onblocked = () => reject(new Error('IndexedDB blocked'));
  }).catch((error) => {
    dbPromise = null;
    throw error;
  });
  return dbPromise;
}

function runTransaction(mode, operation) {
  return openDatabase().then((db) => new Promise((resolve, reject) => {
    const transaction = db.transaction(STORE_NAME, mode);
    const store = transaction.objectStore(STORE_NAME);
    let result;
    let failed = false;
    const request = operation(store);
    if (request) {
      request.onsuccess = () => { result = request.result; };
      request.onerror = () => { failed = true; reject(request.error || new Error('IndexedDB request failed')); };
    }
    transaction.oncomplete = () => { if (!failed) resolve(result); };
    transaction.onerror = () => { failed = true; reject(transaction.error || new Error('IndexedDB transaction failed')); };
    transaction.onabort = () => { failed = true; reject(transaction.error || new Error('IndexedDB transaction aborted')); };
  }));
}

export function cacheGet(key) {
  return runTransaction('readonly', (store) => store.get(key));
}

export function cacheSet(key, value) {
  return runTransaction('readwrite', (store) => store.put(value, key));
}

export function cacheDelete(key) {
  return runTransaction('readwrite', (store) => store.delete(key));
}

export function cacheKeys() {
  return runTransaction('readonly', (store) => store.getAllKeys());
}
