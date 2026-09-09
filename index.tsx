/*
 * Vencord PGP - End-to-end encryption for Discord
 * https://github.com/17z7h0m4s/vencord-pgp
 * 
 * Inspired by gnupg-discord (https://github.com/ibnaleem/gnupg-discord)
 * Uses OpenPGP.js (https://openpgpjs.org/)
 * 
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

import { ApplicationCommandInputType, ApplicationCommandOptionType, findOption } from "@api/Commands";
import { definePluginSettings } from "@api/Settings";
import { Logger } from "@utils/Logger";
import { Margins } from "@utils/margins";
import definePlugin, { OptionType } from "@utils/types";
import { RenderModalProps } from "@vencord/discord-types";
import { Button, Forms, Modal, openModal, React, Select, TabBar, Text, TextArea, TextInput, Toasts, useCallback, useEffect, UserStore, useState } from "@webpack/common";

const logger = new Logger("PGP");

// ============================================================================
// OPENPGP LOADER
// ============================================================================

let openpgp: any = null;
let openpgpLoaded = false;
let openpgpLoadPromise: Promise<void> | null = null;

const OPENPGP_CDN_URLS = [
    "https://cdn.jsdelivr.net/npm/openpgp@5.11.2/dist/openpgp.min.js",
    "https://unpkg.com/openpgp@5.11.2/dist/openpgp.min.js",
];

async function loadOpenPGP(): Promise<void> {
    if (openpgpLoaded) return;
    if (openpgpLoadPromise) return openpgpLoadPromise;

    openpgpLoadPromise = (async () => {
        if ((window as any).openpgp) {
            openpgp = (window as any).openpgp;
            openpgpLoaded = true;
            logger.info("OpenPGP.js already available");
            return;
        }

        let lastError: unknown;
        for (const src of OPENPGP_CDN_URLS) {
            try {
                await new Promise<void>((resolve, reject) => {
                    const script = document.createElement("script");
                    script.src = src;
                    script.async = true;
                    script.onload = () => resolve();
                    script.onerror = () => reject(new Error(`Failed to load ${src}`));
                    document.head.appendChild(script);
                });

                openpgp = (window as any).openpgp;
                if (!openpgp) throw new Error("openpgp global missing after script load");
                openpgpLoaded = true;
                logger.info(`OpenPGP.js loaded from ${src}`);
                return;
            } catch (err) {
                lastError = err;
                logger.warn("CDN load failed, trying next:", err);
            }
        }
        throw lastError ?? new Error("Failed to load OpenPGP.js from all CDNs");
    })();

    return openpgpLoadPromise;
}

function requireOpenPGP() {
    if (!openpgpLoaded || !openpgp) {
        throw new Error("OpenPGP.js not loaded yet. Please wait a moment and try again.");
    }
    return openpgp;
}

// ============================================================================
// CONSTANTS
// ============================================================================

const KEYSERVERS = {
    OPENPGP: "https://keys.openpgp.org",
    UBUNTU: "https://keyserver.ubuntu.com",
    MIT: "https://pgp.mit.edu",
} as const;

type KeyserverName = keyof typeof KEYSERVERS;

// ============================================================================
// SETTINGS
// ============================================================================

const settings = definePluginSettings({
    privateKey: {
        type: OptionType.STRING,
        description: "Your PGP private key (armored format)",
        default: "",
        hidden: true,
    },
    publicKey: {
        type: OptionType.STRING,
        description: "Your PGP public key (armored format)",
        default: "",
        hidden: true,
    },
    passphrase: {
        type: OptionType.STRING,
        description: "Passphrase for your private key",
        default: "",
        hidden: true,
    },
    knownPublicKeys: {
        type: OptionType.STRING,
        description: "JSON map of user IDs to their public keys",
        default: "{}",
        hidden: true,
    },
    signMessages: {
        type: OptionType.BOOLEAN,
        description: "Sign encrypted messages with your private key",
        default: true,
    },
    encryptionIndicator: {
        type: OptionType.STRING,
        description: "Prefix for encrypted messages (visual indicator)",
        default: "🔒",
    },
});

// ============================================================================
// KEY MANAGER
// ============================================================================

interface StoredKey {
    publicKey: string;
    fingerprint: string;
    userIDs: string[];
    addedAt: number;
    verified: boolean;
}

class KeyManager {
    private keyCache: Map<string, StoredKey> = new Map();

    constructor() {
        this.loadKeys();
    }

    private loadKeys(): void {
        try {
            const stored = JSON.parse(settings.store.knownPublicKeys || "{}");
            this.keyCache = new Map(Object.entries(stored));
            logger.info(`Loaded ${this.keyCache.size} known public keys`);
        } catch (err) {
            logger.error("Failed to load keys:", err);
            this.keyCache = new Map();
        }
    }

    private saveKeys(): void {
        settings.store.knownPublicKeys = JSON.stringify(Object.fromEntries(this.keyCache));
    }

    async importPublicKeyForUser(userId: string, armoredKey: string): Promise<StoredKey> {
        const pgp = requireOpenPGP();
        const key = await pgp.readKey({ armoredKey });
        const storedKey: StoredKey = {
            publicKey: armoredKey,
            fingerprint: key.getFingerprint().toUpperCase(),
            userIDs: key.getUserIDs(),
            addedAt: Date.now(),
            verified: false,
        };
        this.keyCache.set(userId, storedKey);
        this.saveKeys();
        logger.info(`Imported public key for user ${userId}`);
        return storedKey;
    }

    getPublicKeyForUser(userId: string): string | null {
        return this.keyCache.get(userId)?.publicKey || null;
    }

    getAllKeysWithUsers(): Array<{ userId: string; key: StoredKey }> {
        return Array.from(this.keyCache.entries()).map(([userId, key]) => ({ userId, key }));
    }

    getAllPublicKeys(): string[] {
        return Array.from(this.keyCache.values()).map(k => k.publicKey);
    }

    removeKeyForUser(userId: string): boolean {
        const had = this.keyCache.delete(userId);
        if (had) this.saveKeys();
        return had;
    }

    verifyKey(userId: string): boolean {
        const stored = this.keyCache.get(userId);
        if (!stored) return false;
        stored.verified = true;
        this.saveKeys();
        return true;
    }
}

// ============================================================================
// PGP ENGINE
// ============================================================================

class PGPEngine {
    private keyManager: KeyManager;
    private cachedPrivateKey: any = null;
    private cachedPublicKey: any = null;

    constructor(keyMgr: KeyManager) {
        this.keyManager = keyMgr;
    }

    async initialize(): Promise<void> {
        await loadOpenPGP();
        await this.loadKeyPair();
    }

    private async loadKeyPair(): Promise<void> {
        const pgp = requireOpenPGP();
        const privateKeyArmored = settings.store.privateKey;
        const publicKeyArmored = settings.store.publicKey;
        const { passphrase } = settings.store;

        if (!privateKeyArmored || !publicKeyArmored) {
            this.cachedPrivateKey = null;
            this.cachedPublicKey = null;
            return;
        }

        try {
            const privateKey = await pgp.readPrivateKey({ armoredKey: privateKeyArmored });
            this.cachedPrivateKey = privateKey.isDecrypted()
                ? privateKey
                : await pgp.decryptKey({ privateKey, passphrase });
            this.cachedPublicKey = await pgp.readKey({ armoredKey: publicKeyArmored });
            logger.info("Key pair loaded");
        } catch (err) {
            logger.error("Failed to load key pair:", err);
            this.cachedPrivateKey = null;
            this.cachedPublicKey = null;
        }
    }

    async generateKeyPair(
        name: string,
        email: string,
        passphrase: string,
        type: "ecc" | "rsa" = "ecc"
    ): Promise<{ publicKey: string; privateKey: string }> {
        const pgp = requireOpenPGP();

        const keyOptions: any = {
            type,
            userIDs: [{ name, email }],
            passphrase,
            format: "armored",
        };

        if (type === "ecc") {
            keyOptions.curve = "curve25519";
        } else {
            keyOptions.rsaBits = 4096;
        }

        const { privateKey, publicKey } = await pgp.generateKey(keyOptions);
        settings.store.privateKey = privateKey;
        settings.store.publicKey = publicKey;
        settings.store.passphrase = passphrase;
        await this.loadKeyPair();
        return { publicKey, privateKey };
    }

    async importPrivateKey(armoredKey: string, passphrase: string): Promise<void> {
        const pgp = requireOpenPGP();
        let privateKey = await pgp.readPrivateKey({ armoredKey });
        if (!privateKey.isDecrypted()) {
            privateKey = await pgp.decryptKey({ privateKey, passphrase });
        }
        const publicKey = privateKey.toPublic().armor();
        settings.store.privateKey = armoredKey;
        settings.store.publicKey = publicKey;
        settings.store.passphrase = passphrase;
        await this.loadKeyPair();
    }

    async encrypt(plaintext: string, recipientPublicKey: string, sign: boolean = true): Promise<string> {
        const pgp = requireOpenPGP();
        const encryptionKey = await pgp.readKey({ armoredKey: recipientPublicKey });

        const encryptionKeys = this.cachedPublicKey
            ? [encryptionKey, this.cachedPublicKey]
            : [encryptionKey];

        const options: any = {
            message: await pgp.createMessage({ text: plaintext }),
            encryptionKeys,
            format: "armored",
        };

        if (sign && this.cachedPrivateKey) {
            options.signingKeys = this.cachedPrivateKey;
        }

        return await pgp.encrypt(options);
    }

    async decrypt(armoredMessage: string): Promise<{ decrypted: string; verified: boolean }> {
        const pgp = requireOpenPGP();
        if (!this.cachedPrivateKey) {
            throw new Error("No private key configured");
        }

        const message = await pgp.readMessage({ armoredMessage });
        const options: any = {
            message,
            decryptionKeys: this.cachedPrivateKey,
        };

        const verificationKeys: any[] = [];
        if (this.cachedPublicKey) verificationKeys.push(this.cachedPublicKey);
        for (const key of this.keyManager.getAllPublicKeys()) {
            try {
                verificationKeys.push(await pgp.readKey({ armoredKey: key }));
            } catch { /* skip invalid */ }
        }
        if (verificationKeys.length > 0) options.verificationKeys = verificationKeys;

        const { data: decrypted, signatures } = await pgp.decrypt(options);

        let verified = false;
        if (signatures?.length) {
            for (const sig of signatures) {
                try {
                    await sig.verified;
                    verified = true;
                    break;
                } catch { /* continue */ }
            }
        }

        return { decrypted, verified };
    }

    async sign(text: string): Promise<string> {
        const pgp = requireOpenPGP();
        if (!this.cachedPrivateKey) throw new Error("No private key configured");
        const message = await pgp.createCleartextMessage({ text });
        return await pgp.sign({
            message,
            signingKeys: this.cachedPrivateKey,
            format: "armored",
        });
    }

    async verify(signedMessage: string): Promise<{ valid: boolean; text: string; signedBy?: string }> {
        const pgp = requireOpenPGP();
        try {
            const message = await pgp.readCleartextMessage({ cleartextMessage: signedMessage });
            const verificationKeys: any[] = [];
            if (this.cachedPublicKey) verificationKeys.push(this.cachedPublicKey);
            for (const key of this.keyManager.getAllPublicKeys()) {
                try {
                    verificationKeys.push(await pgp.readKey({ armoredKey: key }));
                } catch { /* skip */ }
            }

            if (verificationKeys.length === 0) {
                return { valid: false, text: message.getText() };
            }

            const { data: text, signatures } = await pgp.verify({ message, verificationKeys });
            for (const sig of signatures) {
                try {
                    await sig.verified;
                    return { valid: true, text, signedBy: sig.keyID?.toHex?.() };
                } catch { /* try next */ }
            }
            return { valid: false, text };
        } catch (err) {
            return { valid: false, text: "", signedBy: `Error: ${err}` };
        }
    }

    async getKeyInfo(armoredKey: string): Promise<{ fingerprint: string; userIDs: string[]; created: Date }> {
        const pgp = requireOpenPGP();
        let key;
        try {
            key = await pgp.readPrivateKey({ armoredKey });
        } catch {
            key = await pgp.readKey({ armoredKey });
        }
        return {
            fingerprint: key.getFingerprint().toUpperCase(),
            userIDs: key.getUserIDs(),
            created: key.keyPacket.created,
        };
    }

    async searchKeyserver(
        query: string,
        keyserver: KeyserverName = "OPENPGP"
    ): Promise<{ found: boolean; keys: string[] }> {
        const serverUrl = KEYSERVERS[keyserver];
        try {
            const searchParam = query.includes("@")
                ? query
                : query.startsWith("0x")
                    ? query
                    : `0x${query}`;
            const response = await fetch(
                `${serverUrl}/pks/lookup?op=get&options=mr&search=${encodeURIComponent(searchParam)}`
            );
            if (response.ok) {
                const text = await response.text();
                const keys =
                    text.match(/-----BEGIN PGP PUBLIC KEY BLOCK-----[\s\S]*?-----END PGP PUBLIC KEY BLOCK-----/g) ||
                    [];
                return { found: keys.length > 0, keys };
            }
            return { found: false, keys: [] };
        } catch {
            return { found: false, keys: [] };
        }
    }

    hasKeyPair(): boolean {
        return this.cachedPrivateKey !== null;
    }

    getFingerprint(): string | null {
        return this.cachedPublicKey?.getFingerprint().toUpperCase() || null;
    }

    getPublicKey(): string | null {
        return settings.store.publicKey || null;
    }

    clearKeys(): void {
        settings.store.privateKey = "";
        settings.store.publicKey = "";
        settings.store.passphrase = "";
        this.cachedPrivateKey = null;
        this.cachedPublicKey = null;
    }
}

// ============================================================================
// GLOBALS
// ============================================================================

const keyManager = new KeyManager();
const pgpEngine = new PGPEngine(keyManager);

function formatFingerprint(fp: string): string {
    return fp.match(/.{1,4}/g)?.join(" ") || fp;
}

function toast(message: string, type: typeof Toasts.Type[keyof typeof Toasts.Type] = Toasts.Type.MESSAGE) {
    Toasts.show({ message, type, id: Toasts.genId() });
}

// ============================================================================
// UI
// ============================================================================

enum Tab {
    MyKey = "my-key",
    Contacts = "contacts",
    Generate = "generate",
    Import = "import",
    Keyserver = "keyserver",
}

interface KeyInfo {
    fingerprint: string;
    userIDs: string[];
    created: Date;
}

interface KeyserverResult {
    key: string;
    info: KeyInfo | null;
}

function KeyManagerModal(props: RenderModalProps) {
    const [tab, setTab] = useState<Tab>(Tab.MyKey);
    const [ready, setReady] = useState(openpgpLoaded);

    useEffect(() => {
        if (!openpgpLoaded) {
            loadOpenPGP()
                .then(() => setReady(true))
                .catch(() => setReady(false));
        }
    }, []);

    if (!ready) {
        return (
            <Modal {...props} title="🔐 PGP Key Manager" size="md">
                <div style={{ padding: "32px", textAlign: "center" }}>
                    <Text variant="text-lg/normal">Loading OpenPGP.js...</Text>
                </div>
            </Modal>
        );
    }

    return (
        <Modal {...props} title="🔐 PGP Key Manager" size="lg">
            <TabBar
                type="top"
                look="brand"
                selectedItem={tab}
                onItemSelect={setTab}
                className={Margins.bottom16}
            >
                <TabBar.Item id={Tab.MyKey}>My Key</TabBar.Item>
                <TabBar.Item id={Tab.Contacts}>Contacts</TabBar.Item>
                <TabBar.Item id={Tab.Generate}>Generate</TabBar.Item>
                <TabBar.Item id={Tab.Import}>Import</TabBar.Item>
                <TabBar.Item id={Tab.Keyserver}>Keyserver</TabBar.Item>
            </TabBar>
            {tab === Tab.MyKey && <MyKeyTab />}
            {tab === Tab.Contacts && <ContactsTab />}
            {tab === Tab.Generate && <GenerateTab />}
            {tab === Tab.Import && <ImportTab />}
            {tab === Tab.Keyserver && <KeyserverTab />}
        </Modal>
    );
}

function MyKeyTab() {
    const [keyInfo, setKeyInfo] = useState<KeyInfo | null>(null);
    const [loading, setLoading] = useState(true);

    useEffect(() => {
        (async () => {
            const pk = pgpEngine.getPublicKey();
            if (pk) {
                try {
                    setKeyInfo(await pgpEngine.getKeyInfo(pk));
                } catch { /* ignore */ }
            }
            setLoading(false);
        })();
    }, []);

    if (loading) return <Text>Loading...</Text>;
    if (!keyInfo) {
        return (
            <div style={{ padding: "16px", textAlign: "center" }}>
                <Text variant="heading-md/normal">No key pair configured</Text>
                <Text variant="text-md/normal" style={{ color: "var(--text-muted)", marginTop: "8px" }}>
                    Go to Generate tab to create a new key.
                </Text>
            </div>
        );
    }

    const publicKey = pgpEngine.getPublicKey() || "";

    return (
        <div style={{ padding: "8px" }}>
            <section className={Margins.bottom16}>
                <Forms.FormTitle>Key Information</Forms.FormTitle>
                <div
                    style={{
                        background: "var(--background-secondary)",
                        padding: "16px",
                        borderRadius: "8px",
                    }}
                >
                    <div style={{ marginBottom: "8px" }}>
                        <Text variant="text-sm/semibold">Fingerprint:</Text>
                    </div>
                    <Text style={{ fontFamily: "monospace", wordBreak: "break-all" }}>
                        {formatFingerprint(keyInfo.fingerprint)}
                    </Text>
                    <div style={{ marginTop: "12px", marginBottom: "8px" }}>
                        <Text variant="text-sm/semibold">User ID:</Text>
                    </div>
                    <Text>{keyInfo.userIDs.join(", ")}</Text>
                </div>
            </section>
            <section>
                <Forms.FormTitle>Public Key</Forms.FormTitle>
                <TextArea
                    value={publicKey}
                    onChange={() => { /* read-only */ }}
                    disabled
                    rows={6}
                    style={{ width: "100%", fontFamily: "monospace", fontSize: "11px" }}
                />
                <div style={{ display: "flex", gap: "8px", marginTop: "8px" }}>
                    <Button
                        onClick={() => {
                            navigator.clipboard.writeText(publicKey);
                            toast("Copied!", Toasts.Type.SUCCESS);
                        }}
                    >
                        Copy
                    </Button>
                    <Button
                        color={Button.Colors.RED}
                        onClick={() => {
                            if (confirm("Delete keys?")) {
                                pgpEngine.clearKeys();
                                setKeyInfo(null);
                            }
                        }}
                    >
                        Delete
                    </Button>
                </div>
            </section>
        </div>
    );
}

function ContactsTab() {
    const [contacts, setContacts] = useState(keyManager.getAllKeysWithUsers());

    if (contacts.length === 0) {
        return (
            <div style={{ padding: "16px", textAlign: "center" }}>
                <Text variant="heading-md/normal">No contacts</Text>
                <Text variant="text-md/normal" style={{ color: "var(--text-muted)" }}>
                    Import keys in the Import tab.
                </Text>
            </div>
        );
    }

    return (
        <div style={{ padding: "8px" }}>
            <Forms.FormTitle>Contacts ({contacts.length})</Forms.FormTitle>
            {contacts.map(({ userId, key }) => {
                const user = UserStore.getUser(userId);
                return (
                    <div
                        key={userId}
                        style={{
                            background: "var(--background-secondary)",
                            padding: "12px",
                            borderRadius: "8px",
                            marginBottom: "8px",
                            display: "flex",
                            justifyContent: "space-between",
                            alignItems: "center",
                        }}
                    >
                        <div>
                            <Text variant="text-md/semibold">{user?.username || userId}</Text>
                            {key.verified && (
                                <span
                                    style={{
                                        marginLeft: "8px",
                                        background: "var(--status-positive)",
                                        color: "white",
                                        padding: "2px 6px",
                                        borderRadius: "4px",
                                        fontSize: "10px",
                                    }}
                                >
                                    ✓
                                </span>
                            )}
                            <div>
                                <Text
                                    variant="text-xs/normal"
                                    style={{ fontFamily: "monospace", color: "var(--text-muted)" }}
                                >
                                    {key.fingerprint.substring(0, 16)}...
                                </Text>
                            </div>
                        </div>
                        <div style={{ display: "flex", gap: "8px" }}>
                            {!key.verified && (
                                <Button
                                    size={Button.Sizes.SMALL}
                                    onClick={() => {
                                        keyManager.verifyKey(userId);
                                        setContacts(keyManager.getAllKeysWithUsers());
                                    }}
                                >
                                    Verify
                                </Button>
                            )}
                            <Button
                                size={Button.Sizes.SMALL}
                                color={Button.Colors.RED}
                                onClick={() => {
                                    keyManager.removeKeyForUser(userId);
                                    setContacts(keyManager.getAllKeysWithUsers());
                                }}
                            >
                                Remove
                            </Button>
                        </div>
                    </div>
                );
            })}
        </div>
    );
}

function GenerateTab() {
    const [name, setName] = useState("");
    const [email, setEmail] = useState("");
    const [pass, setPass] = useState("");
    const [pass2, setPass2] = useState("");
    const [type, setType] = useState<"ecc" | "rsa">("ecc");
    const [generating, setGenerating] = useState(false);

    const generate = useCallback(async () => {
        if (!name || !email) {
            toast("Name and email required", Toasts.Type.FAILURE);
            return;
        }
        if (pass !== pass2) {
            toast("Passphrases don't match", Toasts.Type.FAILURE);
            return;
        }
        if (pass.length < 8) {
            toast("Passphrase too short (8+ chars)", Toasts.Type.FAILURE);
            return;
        }

        setGenerating(true);
        try {
            await pgpEngine.generateKeyPair(name, email, pass, type);
            toast("Key pair generated!", Toasts.Type.SUCCESS);
            setName("");
            setEmail("");
            setPass("");
            setPass2("");
        } catch (e) {
            toast(`Error: ${e}`, Toasts.Type.FAILURE);
        } finally {
            setGenerating(false);
        }
    }, [name, email, pass, pass2, type]);

    return (
        <div style={{ padding: "8px" }}>
            <Forms.FormTitle>Generate New Key Pair</Forms.FormTitle>
            <div className={Margins.bottom16}>
                <Forms.FormTitle>Name</Forms.FormTitle>
                <TextInput value={name} onChange={setName} placeholder="Your Name" style={{ width: "100%" }} />
            </div>
            <div className={Margins.bottom16}>
                <Forms.FormTitle>Email</Forms.FormTitle>
                <TextInput value={email} onChange={setEmail} placeholder="you@example.com" style={{ width: "100%" }} />
            </div>
            <div className={Margins.bottom16}>
                <Forms.FormTitle>Passphrase</Forms.FormTitle>
                <TextInput type="password" value={pass} onChange={setPass} placeholder="Min 8 characters" style={{ width: "100%" }} />
            </div>
            <div className={Margins.bottom16}>
                <Forms.FormTitle>Confirm Passphrase</Forms.FormTitle>
                <TextInput type="password" value={pass2} onChange={setPass2} placeholder="Confirm" style={{ width: "100%" }} />
            </div>
            <div className={Margins.bottom16}>
                <Forms.FormTitle>Key Type</Forms.FormTitle>
                <Select
                    options={[
                        { value: "ecc", label: "ECC (Curve25519)" },
                        { value: "rsa", label: "RSA 4096" },
                    ]}
                    select={setType}
                    isSelected={v => v === type}
                    serialize={v => String(v)}
                />
            </div>
            <Button onClick={generate} disabled={generating}>
                {generating ? "Generating..." : "Generate"}
            </Button>
        </div>
    );
}

function ImportTab() {
    const [mode, setMode] = useState<"contact" | "private">("contact");
    const [key, setKey] = useState("");
    const [pass, setPass] = useState("");
    const [userId, setUserId] = useState("");
    const [importing, setImporting] = useState(false);

    const doImport = useCallback(async () => {
        if (!key.trim()) {
            toast("Paste a key", Toasts.Type.FAILURE);
            return;
        }
        setImporting(true);
        try {
            if (mode === "private") {
                await pgpEngine.importPrivateKey(key, pass);
                toast("Private key imported!", Toasts.Type.SUCCESS);
            } else {
                if (!userId.trim()) {
                    toast("Enter user ID", Toasts.Type.FAILURE);
                    setImporting(false);
                    return;
                }
                await keyManager.importPublicKeyForUser(userId.trim(), key);
                toast("Contact key imported!", Toasts.Type.SUCCESS);
            }
            setKey("");
            setPass("");
            setUserId("");
        } catch (e) {
            toast(`Error: ${e}`, Toasts.Type.FAILURE);
        } finally {
            setImporting(false);
        }
    }, [mode, key, pass, userId]);

    return (
        <div style={{ padding: "8px" }}>
            <Forms.FormTitle>Import Key</Forms.FormTitle>
            <div className={Margins.bottom16}>
                <Forms.FormTitle>Type</Forms.FormTitle>
                <Select
                    options={[
                        { value: "contact", label: "Contact's Public Key" },
                        { value: "private", label: "My Private Key" },
                    ]}
                    select={setMode}
                    isSelected={v => v === mode}
                    serialize={v => String(v)}
                />
            </div>
            {mode === "contact" && (
                <div className={Margins.bottom16}>
                    <Forms.FormTitle>Discord User ID</Forms.FormTitle>
                    <TextInput
                        value={userId}
                        onChange={setUserId}
                        placeholder="Right-click user → Copy User ID"
                        style={{ width: "100%" }}
                    />
                </div>
            )}
            <div className={Margins.bottom16}>
                <Forms.FormTitle>PGP Key</Forms.FormTitle>
                <TextArea
                    value={key}
                    onChange={setKey}
                    placeholder="-----BEGIN PGP PUBLIC KEY BLOCK-----"
                    rows={8}
                    style={{ width: "100%", fontFamily: "monospace", fontSize: "11px" }}
                />
            </div>
            {mode === "private" && (
                <div className={Margins.bottom16}>
                    <Forms.FormTitle>Passphrase</Forms.FormTitle>
                    <TextInput
                        type="password"
                        value={pass}
                        onChange={setPass}
                        placeholder="Key passphrase"
                        style={{ width: "100%" }}
                    />
                </div>
            )}
            <Button onClick={doImport} disabled={importing}>
                {importing ? "Importing..." : "Import"}
            </Button>
        </div>
    );
}

function KeyserverTab() {
    const [query, setQuery] = useState("");
    const [searching, setSearching] = useState(false);
    const [results, setResults] = useState<KeyserverResult[]>([]);
    const [selected, setSelected] = useState<string | null>(null);
    const [importId, setImportId] = useState("");

    const search = useCallback(async () => {
        if (!query.trim()) return;
        setSearching(true);
        setResults([]);
        try {
            const r = await pgpEngine.searchKeyserver(query.trim());
            if (r.found) {
                const res: KeyserverResult[] = [];
                for (const k of r.keys.slice(0, 5)) {
                    try {
                        res.push({ key: k, info: await pgpEngine.getKeyInfo(k) });
                    } catch {
                        res.push({ key: k, info: null });
                    }
                }
                setResults(res);
                toast(`Found ${r.keys.length} key(s)`, Toasts.Type.SUCCESS);
            } else {
                toast("No keys found", Toasts.Type.FAILURE);
            }
        } finally {
            setSearching(false);
        }
    }, [query]);

    return (
        <div style={{ padding: "8px" }}>
            <Forms.FormTitle>Search Keyserver (keys.openpgp.org)</Forms.FormTitle>
            <div style={{ display: "flex", gap: "8px", marginBottom: "16px" }}>
                <TextInput
                    value={query}
                    onChange={setQuery}
                    placeholder="Email or key ID"
                    style={{ flex: 1 }}
                />
                <Button onClick={search} disabled={searching}>
                    {searching ? "..." : "Search"}
                </Button>
            </div>
            {results.length > 0 && (
                <div
                    style={{
                        background: "var(--background-secondary)",
                        padding: "12px",
                        borderRadius: "8px",
                    }}
                >
                    {results.map(({ key, info }, i) => (
                        <div
                            key={i}
                            onClick={() => setSelected(key)}
                            style={{
                                padding: "8px",
                                marginBottom: "4px",
                                borderRadius: "4px",
                                cursor: "pointer",
                                background:
                                    selected === key
                                        ? "var(--brand-experiment)"
                                        : "var(--background-tertiary)",
                            }}
                        >
                            <Text variant="text-sm/semibold">
                                {info?.userIDs?.[0] || `Key ${i + 1}`}
                            </Text>
                            {info && (
                                <div>
                                    <Text
                                        variant="text-xs/normal"
                                        style={{ fontFamily: "monospace" }}
                                    >
                                        {info.fingerprint.substring(0, 16)}...
                                    </Text>
                                </div>
                            )}
                        </div>
                    ))}
                    {selected && (
                        <div style={{ marginTop: "12px", display: "flex", gap: "8px" }}>
                            <TextInput
                                value={importId}
                                onChange={setImportId}
                                placeholder="Discord User ID"
                                style={{ width: "100%", flex: 1 }}
                            />
                            <Button
                                onClick={async () => {
                                    if (!importId.trim()) return;
                                    try {
                                        await keyManager.importPublicKeyForUser(
                                            importId.trim(),
                                            selected
                                        );
                                        toast("Imported!", Toasts.Type.SUCCESS);
                                        setSelected(null);
                                        setImportId("");
                                    } catch (e) {
                                        toast(`Error: ${e}`, Toasts.Type.FAILURE);
                                    }
                                }}
                            >
                                Import
                            </Button>
                        </div>
                    )}
                </div>
            )}
        </div>
    );
}

function openKeyManagerModal() {
    openModal(props => <KeyManagerModal {...props} />);
}

async function ensureOpenPGP() {
    if (!openpgpLoaded) {
        await loadOpenPGP();
    }
}

// ============================================================================
// PLUGIN
// ============================================================================

export default definePlugin({
    name: "PGP",
    description: "End-to-end PGP encryption for Discord. Use /pgp commands.",
    authors: [{ name: "17z7h0m4s", id: 0n }, { name: "Mr.Gibson", id: 1536452924253929472n }],
    dependencies: ["CommandsAPI"],
    tags: ["Privacy", "Utility"],
    settings,

    commands: [
        {
            name: "pgp",
            description: "PGP encryption commands",
            inputType: ApplicationCommandInputType.BUILT_IN_TEXT,
            options: [
                {
                    name: "keys",
                    description: "Open key manager",
                    type: ApplicationCommandOptionType.SUB_COMMAND,
                },
                {
                    name: "encrypt",
                    description: "Encrypt a message",
                    type: ApplicationCommandOptionType.SUB_COMMAND,
                    options: [
                        {
                            name: "message",
                            description: "Message to encrypt",
                            type: ApplicationCommandOptionType.STRING,
                            required: true,
                        },
                        {
                            name: "user",
                            description: "Recipient",
                            type: ApplicationCommandOptionType.USER,
                            required: true,
                        },
                    ],
                },
                {
                    name: "decrypt",
                    description: "Decrypt a message",
                    type: ApplicationCommandOptionType.SUB_COMMAND,
                    options: [
                        {
                            name: "message",
                            description: "PGP message block",
                            type: ApplicationCommandOptionType.STRING,
                            required: true,
                        },
                    ],
                },
                {
                    name: "sign",
                    description: "Sign a message",
                    type: ApplicationCommandOptionType.SUB_COMMAND,
                    options: [
                        {
                            name: "message",
                            description: "Message to sign",
                            type: ApplicationCommandOptionType.STRING,
                            required: true,
                        },
                    ],
                },
                {
                    name: "verify",
                    description: "Verify a signature",
                    type: ApplicationCommandOptionType.SUB_COMMAND,
                    options: [
                        {
                            name: "message",
                            description: "Signed message",
                            type: ApplicationCommandOptionType.STRING,
                            required: true,
                        },
                    ],
                },
                {
                    name: "sharekey",
                    description: "Share your public key",
                    type: ApplicationCommandOptionType.SUB_COMMAND,
                },
                {
                    name: "fingerprint",
                    description: "Show your fingerprint",
                    type: ApplicationCommandOptionType.SUB_COMMAND,
                },
            ],
            async execute(args) {
                try {
                    await ensureOpenPGP();
                } catch {
                    return { content: "❌ Failed to load OpenPGP.js (CDN blocked?)" };
                }

                const sub =
                    args.find(
                        a =>
                            a.name === "keys" ||
                            a.name === "encrypt" ||
                            a.name === "decrypt" ||
                            a.name === "sign" ||
                            a.name === "verify" ||
                            a.name === "sharekey" ||
                            a.name === "fingerprint"
                    ) ?? args[0];

                const subName = sub?.name;
                const getOpt = (n: string) =>
                    findOption(args, n) ??
                    (sub as any)?.options?.find((o: any) => o.name === n)?.value;

                switch (subName) {
                    case "keys":
                        openKeyManagerModal();
                        return { content: "Opening key manager..." };

                    case "encrypt": {
                        const userId = String(getOpt("user") ?? "");
                        const message = String(getOpt("message") ?? "");
                        const key = keyManager.getPublicKeyForUser(userId);
                        if (!key) {
                            return {
                                content:
                                    "❌ No key for this user. Use `/pgp keys` → Import to add their public key.",
                            };
                        }
                        try {
                            const enc = await pgpEngine.encrypt(
                                message,
                                key,
                                settings.store.signMessages
                            );
                            return {
                                content: `${settings.store.encryptionIndicator}\n${enc}`,
                            };
                        } catch (e) {
                            return { content: `❌ ${e}` };
                        }
                    }

                    case "decrypt": {
                        try {
                            const r = await pgpEngine.decrypt(String(getOpt("message") ?? ""));
                            return {
                                content: `🔓${r.verified ? " ✅" : ""}\n${r.decrypted}`,
                            };
                        } catch (e) {
                            return { content: `❌ ${e}` };
                        }
                    }

                    case "sign": {
                        if (!pgpEngine.hasKeyPair()) {
                            return { content: "❌ No key. Use `/pgp keys` to generate one." };
                        }
                        try {
                            const s = await pgpEngine.sign(String(getOpt("message") ?? ""));
                            return { content: `✍️\n\`\`\`\n${s}\n\`\`\`` };
                        } catch (e) {
                            return { content: `❌ ${e}` };
                        }
                    }

                    case "verify": {
                        try {
                            const r = await pgpEngine.verify(String(getOpt("message") ?? ""));
                            return {
                                content: r.valid
                                    ? `✅ Valid signature\n\n${r.text}`
                                    : `❌ Invalid\n\n${r.text}`,
                            };
                        } catch (e) {
                            return { content: `❌ ${e}` };
                        }
                    }

                    case "sharekey": {
                        const k = pgpEngine.getPublicKey();
                        return k
                            ? { content: `📤\n\`\`\`\n${k}\n\`\`\`` }
                            : { content: "❌ No key configured" };
                    }

                    case "fingerprint": {
                        const fp = pgpEngine.getFingerprint();
                        return fp
                            ? { content: `🔑 \`${formatFingerprint(fp)}\`` }
                            : { content: "❌ No key configured" };
                    }

                    default:
                        return { content: "❌ Unknown subcommand" };
                }
            },
        },
    ],

    async start() {
        logger.info("PGP plugin starting...");
        try {
            await loadOpenPGP();
            await pgpEngine.initialize();
            logger.info("PGP plugin ready");
        } catch (err) {
            logger.error("Failed to initialize:", err);
        }
    },

    stop() {
        logger.info("PGP plugin stopped");
    },
});
