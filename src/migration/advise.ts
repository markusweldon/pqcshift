/**
 * Evidence-backed migration advice. The action follows from three facts the finding already
 * holds: classical status, quantum status and purpose. Targets are offered only when the purpose
 * is established; ML-KEM is never offered for signatures and ML-DSA never for key establishment.
 */
import type { ClassicalStatus, CryptoParams, MigrationAdvice, Observation, Purpose, QuantumStatus, Reference } from '../core/model';
import { REF } from '../registry/algorithms';

interface Facts {
  obs: Observation;
  quantum: QuantumStatus;
  classical: ClassicalStatus;
  classicalReason: string;
}

const RESCAN = 'Rescan with `pqcshift verify --baseline <before.json>`: the finding must be resolved and no new quantum-vulnerable or classically weak usage introduced.';

function advice(partial: Partial<MigrationAdvice> & Pick<MigrationAdvice, 'action' | 'summary'>): MigrationAdvice {
  return { targets: [], preconditions: [], steps: [], validation: [], interoperability: [], rollback: [], references: [], openQuestions: [], expertReview: false, ...partial };
}

const isJwt = (o: Observation) => /jsonwebtoken|^jose\b|jose\.|jwt\.|jws\./.test(o.api) || o.library.name === 'PyJWT' || o.library.name === 'python-jose' || o.library.name === 'jose';
const isCert = (o: Observation) => o.ruleId === 'pem.certificate' || o.ruleId === 'py.cryptography.x509-sign';

function signatureTargets(o: Observation): MigrationAdvice {
  const jwt = isJwt(o);
  const cert = isCert(o);
  const refs: Reference[] = [REF.fips204, REF.fips205, REF.nistTransitions];
  const preconditions = ['Inventory every producer and consumer of these signatures; all verifiers must support the new algorithm before signers switch.'];
  const interoperability: string[] = [];
  if (jwt) {
    refs.push(REF.joseMlDsa);
    preconditions.push('ML-DSA for JOSE is an IETF draft (draft-ietf-cose-dilithium): confirm your JWT library, identity provider, API gateways and token consumers support it before switching.');
    interoperability.push('JWT consumers outside your control (partners, gateways, mobile apps) may pin RS256/ES256.', 'ML-DSA signatures are about 2.4 KB (ML-DSA-44) to 4.6 KB (ML-DSA-87): check header, cookie and URL size limits.');
  }
  if (cert) {
    preconditions.push('Your CA, certificate chain consumers and HSM/KMS must support ML-DSA certificates.');
    interoperability.push('Clients validating this chain must support the new signature algorithm; mixed chains need a transition plan.');
  }
  return advice({
    action: 'migrate-pqc',
    summary: jwt
      ? 'Quantum-vulnerable JWT signing. Plan a move to ML-DSA once your JOSE stack supports it; verify every token consumer first.'
      : cert
        ? 'Quantum-vulnerable certificate signature. Plan a PKI migration to ML-DSA (or SLH-DSA for long-lived roots).'
        : 'Quantum-vulnerable digital signature. Plan a move to ML-DSA (FIPS 204), or SLH-DSA (FIPS 205) where signature size allows.',
    targets: ['ML-DSA-65 (FIPS 204)', 'ML-DSA-87 where CNSA 2.0 applies', 'SLH-DSA (FIPS 205) for long-lived roots and firmware signing', 'A composite or dual signature (classical + ML-DSA) during the transition'],
    preconditions,
    steps: [
      'Introduce the new algorithm behind a signing abstraction, keyed by algorithm identifier, so verifiers can accept both during the transition.',
      'Deploy verification support for ML-DSA to every consumer.',
      'Switch signers to ML-DSA (or dual-sign), then rotate and publish the new public keys.',
      'Remove acceptance of the classical algorithm once no consumer depends on it.',
    ],
    validation: ['Sign/verify round-trip tests with known-answer vectors for the new algorithm.', 'Cross-implementation verification against every consumer.', 'Negative tests: tampered messages and signatures from retired keys must fail.', RESCAN],
    interoperability,
    rollback: ['Keep verification of the classical algorithm enabled until all signers have switched; reverting a signer is then a configuration change.'],
    references: refs,
    openQuestions: ['How long must signatures made today stay verifiable (documents, firmware, audit logs)?'],
  });
}

function keyEstablishmentTargets(o: Observation): MigrationAdvice {
  return advice({
    action: 'migrate-pqc',
    summary: 'Quantum-vulnerable key establishment: traffic recorded today can be decrypted later ("harvest now, decrypt later"). Plan a move to ML-KEM, hybrid with X25519 during the transition.',
    targets: ['X25519MLKEM768 (hybrid) where the protocol supports it', 'ML-KEM-768 (FIPS 203), NIST\'s recommended default', 'ML-KEM-1024 where CNSA 2.0 applies'],
    preconditions: ['Both ends of the exchange must support the new KEM or hybrid group.', 'ML-KEM is a KEM, not a Diffie-Hellman drop-in: the API shape changes from agree(private, peerPublic) to encapsulate(peerPublic) / decapsulate(private, ciphertext).'],
    steps: ['Prefer a protocol-level hybrid (TLS 1.3 X25519MLKEM768, or HPKE with an ML-KEM suite) over hand-built constructions.', 'If building a custom exchange, combine the classical and ML-KEM shared secrets with an approved combiner (NIST SP 800-56C / SP 800-227).', 'Roll out to responders first, then initiators.'],
    validation: ['Interop tests between every pair of peer implementations.', 'Confirm the negotiated group or KEM in logs or telemetry, not just configuration.', RESCAN],
    interoperability: ['ML-KEM-768 public keys are 1,184 bytes and ciphertexts 1,088 bytes: check message size limits and MTU-sensitive paths.'],
    rollback: ['A hybrid exchange can fall back to classical-only by configuration while peers are upgraded.'],
    references: [REF.fips203, REF.sp800227, REF.nistTransitions, ...(o.purpose === 'transport-security' ? [REF.tlsHybrid] : [])],
    openQuestions: ['How long must data protected by this exchange stay confidential?'],
  });
}

function pkeTargets(): MigrationAdvice {
  return advice({
    action: 'migrate-pqc',
    summary: 'Quantum-vulnerable public-key encryption. Restructure as KEM + AEAD: encapsulate a fresh key with ML-KEM and encrypt the data with AES-256-GCM (as HPKE does).',
    targets: ['ML-KEM-768 + AES-256-GCM (KEM/DEM), e.g. HPKE with an ML-KEM suite', 'Hybrid X25519 + ML-KEM-768 during the transition'],
    preconditions: ['ML-KEM cannot encrypt a message directly: this is a design change, not an algorithm swap.', 'Every decrypting party must support the new scheme; existing RSA ciphertexts stay decryptable only with the old keys.'],
    steps: ['Introduce an envelope format that names the KEM and AEAD used.', 'Encrypt new data with ML-KEM + AEAD; keep RSA decryption for existing ciphertexts.', 'Re-encrypt long-lived stored data that must stay confidential beyond the transition.'],
    validation: ['Round-trip tests across all decrypting implementations.', 'Confirm old ciphertexts still decrypt during the transition.', RESCAN],
    rollback: ['Keep RSA decryption available until all data encrypted with it has expired or been re-encrypted.'],
    references: [REF.fips203, REF.sp800227, REF.nistTransitions],
    openQuestions: ['Is this RSA use key transport (wrapping a symmetric key) or encrypting data directly?', 'How long must the encrypted data stay confidential?'],
  });
}

function unknownPurpose(o: Observation): MigrationAdvice {
  return advice({
    action: 'investigate',
    summary: `${o.algorithm ?? 'This key'} is quantum-vulnerable, but the source does not show whether it signs or establishes keys. No target is proposed until the purpose is known.`,
    preconditions: ['Trace where this key is used: signing/verification points to ML-DSA; encryption or key agreement points to ML-KEM.'],
    openQuestions: ['Does this key sign, verify, encrypt, or agree on keys?', 'Which systems hold or consume the public key?'],
    references: [REF.nistTransitions, REF.nccoe],
  });
}

/** BLS signatures, pairings and the proof systems built on them: no approved like-for-like replacement exists. */
function pairingAdvice(o: Observation, reason: string): MigrationAdvice {
  const signs = o.algorithm === 'BLS';
  return advice({
    action: 'replace-now',
    summary: `Weak today, independent of quantum computers: fix this first. ${reason} It is also quantum-vulnerable.`,
    targets: signs ? ['ML-DSA (FIPS 204)', 'ECDSA P-384 only as an interim fix'] : [],
    preconditions: [signs ? 'ML-DSA does not aggregate: if the design combines many BLS signatures into one, it has to change, not just the algorithm.' : 'Establish what the pairing is for (signatures, zero-knowledge proofs, identity-based encryption) before choosing a replacement. None is a drop-in.'],
    steps: ['List what an attacker gains by forging here, and which of these systems face the internet.', 'Until it is replaced, add a layer that does not depend on the pairing, such as an approved signature over the same data, or remove the exposure.', ...(signs ? ['Move signers and verifiers to ML-DSA, then retire the BLS keys.'] : [])],
    validation: ['Confirm verifiers reject the old scheme once migration ends.', RESCAN],
    interoperability: signs ? ['BLS signatures are 48 or 96 bytes on BLS12-381; ML-DSA-44 signatures are 2,420 bytes. Check message, storage and on-chain limits.'] : [],
    references: [REF.usgStatement, REF.pairingCurves, ...(signs ? [REF.fips204] : [])],
    openQuestions: ['Does a protocol you do not control, such as a blockchain, fix this algorithm? If so, follow its migration plan.', ...(signs ? [] : ['What does this pairing protect?'])],
    expertReview: true,
  });
}

function replaceNow(o: Observation, reason: string, quantum: QuantumStatus, classical: ClassicalStatus): MigrationAdvice {
  const a = o.algorithm ?? '';
  let targets: string[] = [];
  let summary = `${classical === 'broken' ? 'Broken' : 'Weak'} today, independent of quantum computers: fix this first. ${reason}`;
  const steps: string[] = [];
  const pqTarget = o.purpose === 'authentication' ? 'ML-DSA (FIPS 204) as the post-quantum target' : o.purpose === 'key-establishment' || o.purpose === 'data-encryption' ? 'ML-KEM (FIPS 203) as the post-quantum target' : 'A post-quantum target once the purpose is known';
  if (quantum === 'vulnerable' && (o.params.hash === 'SHA-1' || o.params.hash === 'MD5') && o.purpose === 'authentication') {
    targets = [`${a} with SHA-256 or stronger as an interim fix`, pqTarget];
    steps.push('Switch the signature hash to SHA-256 or stronger; verifiers must accept the new hash before signers switch.');
  } else if (a === 'MD5' || a === 'SHA-1' || a === 'MD4' || a === 'RIPEMD-160') {
    targets = o.purpose === 'password-storage' ? ['Argon2id', 'scrypt'] : ['SHA-256', 'SHA-384', 'SHA3-256'];
    steps.push('Replace the hash; if digests are stored or compared across systems, migrate stored values or keep dual verification for a window.');
  } else if (['DES', '3DES', 'RC4', 'RC2', 'Blowfish', 'CAST5', 'IDEA'].includes(a)) {
    targets = ['AES-256-GCM', 'ChaCha20-Poly1305'];
    steps.push('Re-encrypt existing data with an AEAD; keep the old cipher for decryption only until migration completes.');
  } else if (o.params.mode === 'ecb') {
    targets = [`${a}-GCM (authenticated encryption)`, 'ChaCha20-Poly1305'];
    steps.push('Switch to an AEAD mode with a unique nonce per message; re-encrypt existing data.');
  } else if (a === 'TLS') {
    targets = ['TLS 1.2 minimum, TLS 1.3 preferred', 'AEAD cipher suites only', 'X25519MLKEM768 key exchange where available (SecP384r1MLKEM1024 where CNSA 2.0 applies)'];
    steps.push('Raise the minimum protocol version and remove broken suites; confirm client compatibility first.');
  } else if (a === 'PBKDF2') {
    targets = ['Argon2id', 'scrypt', 'PBKDF2-HMAC-SHA-256 with at least 600,000 iterations'];
    steps.push('Re-hash on next login; keep verifying old hashes until users have migrated.');
  } else if (a === 'none') {
    targets = ['An explicit signing algorithm with algorithm pinning on verification'];
  } else if (a === 'RSA' && o.params.padding === 'pkcs1v15' && (o.operation === 'encrypt' || o.operation === 'decrypt')) {
    targets = ['RSA-OAEP as an interim fix', 'ML-KEM-768 + AEAD (KEM/DEM) as the post-quantum target'];
  } else if (a === 'RSA' || a === 'DH' || a === 'DSA') {
    targets = a === 'DSA' ? ['ML-DSA (FIPS 204)', 'ECDSA P-384 only as an interim fix'] : [`${a}-3072 as an interim fix`, pqTarget];
  } else if (a === 'ECDSA' || a === 'ECDH' || a === 'EC') {
    targets = [pqTarget, 'P-384 only as an interim fix: NIST has deprecated smaller curves'];
  } else if (o.params.hash === 'SHA-1' || o.params.hash === 'MD5') {
    targets = ['SHA-256 or stronger'];
  }
  if (quantum === 'vulnerable') summary += ' It is also quantum-vulnerable: fold the post-quantum migration into the same change where you can.';
  return advice({
    action: 'replace-now', summary, targets, steps,
    validation: ['Tests covering every read and write path of the affected data.', RESCAN],
    rollback: ['Keep the old algorithm for verification or decryption only, never for new data.'],
    references: [REF.sp800131a, REF.nistTransitions],
  });
}

export function advise(f: Facts): MigrationAdvice {
  const o = f.obs;
  if (o.purpose === 'non-security') {
    return advice({ action: 'none', summary: 'Declared non-security use (for example a checksum or cache key). Keep it out of any security-relevant path.' });
  }

  if (o.algorithm === 'BLS' || o.algorithm === 'Pairing') return pairingAdvice(o, f.classicalReason);

  // TLS configuration
  if (o.purpose === 'transport-security') {
    if (f.classical === 'weak' || f.classical === 'broken') return replaceNow(o, f.classicalReason, f.quantum, f.classical);
    if (f.quantum === 'hybrid' || f.quantum === 'resistant') return advice({ action: 'retain', summary: 'A hybrid post-quantum key exchange group is configured.', validation: ['Confirm the negotiated group in production.'], references: [REF.tlsHybrid] });
    if (o.params.parameterSet === 'classical-groups') {
      return advice({
        action: 'enable-hybrid', summary: 'Key exchange is pinned to classical groups. Add X25519MLKEM768 ahead of them.',
        targets: ['X25519MLKEM768 first, classical groups as fallback', 'SecP384r1MLKEM1024 where CNSA 2.0 applies (RFC 10024)'],
        preconditions: ['The TLS library must support ML-KEM groups (for example OpenSSL 3.5 or later).'],
        steps: ['Prepend X25519MLKEM768 to the configured groups.', 'Confirm peers negotiate it; keep classical groups for older clients.'],
        validation: ['Handshake tests with representative clients.', 'Confirm the negotiated group in logs or with a TLS probe.', RESCAN],
        rollback: ['Remove the hybrid group from the list.'], references: [REF.tlsHybrid, REF.nistTransitions],
      });
    }
    if (o.language === 'webserver') {
      if (!o.algorithm) {
        return advice({
          action: 'investigate', summary: 'The TLS setting comes from a variable or template. Check the rendered configuration, or scan it.',
          openQuestions: ['What value does this variable or template produce in each environment?'], validation: [RESCAN],
        });
      }
      if (o.params.tlsMinVersion || o.params.tlsMaxVersion || o.params.tlsCiphers) {
        return advice({
          action: 'retain', summary: 'Within current minimums. Key exchange is set separately (nginx `ssl_ecdh_curve` or `ssl_conf_command Groups`, Apache `SSLOpenSSLConfCmd Groups`); where it is not set, OpenSSL\'s defaults apply.',
          references: [REF.tlsHybrid],
        });
      }
      return advice({
        action: 'investigate', summary: 'Key exchange groups are left to OpenSSL. From OpenSSL 3.5 the defaults include and prefer hybrid ML-KEM groups (X25519MLKEM768); earlier versions have no ML-KEM groups built in. Confirm the version in production, or list the groups explicitly.',
        preconditions: ['Check the nginx or Apache build and the OpenSSL it links in production.'],
        targets: ['X25519MLKEM768 first, classical groups as fallback', 'SecP384r1MLKEM1024 where CNSA 2.0 applies (RFC 10024)'],
        validation: ['Probe the deployed endpoint and record the negotiated group (planned: `pqcshift probe`).'], references: [REF.tlsHybrid],
        openQuestions: ['Which OpenSSL version serves this endpoint in production?'],
      });
    }
    return advice({
      action: 'investigate', summary: 'TLS with runtime-default key exchange. Confirm the deployed runtime offers a hybrid ML-KEM group (X25519MLKEM768).',
      preconditions: ['Check the runtime (Node.js, Python, Java or Go) and TLS library versions in production.'],
      validation: ['Probe the deployed endpoint and record the negotiated group (planned: `pqcshift probe`).'], references: [REF.tlsHybrid],
      openQuestions: ['Which runtime and TLS library versions serve this endpoint in production?'],
    });
  }

  if (!o.algorithm) {
    return advice({
      action: 'investigate',
      summary: 'The algorithm is decided at runtime (configuration, an argument, or the key type). Resolve it before planning a migration.',
      preconditions: ['Trace the value to its source: configuration, environment, or the key loaded at runtime.'],
      openQuestions: ['Which algorithms can this call receive in each environment?'],
      references: [REF.nccoe],
    });
  }

  if (f.classical === 'broken' || f.classical === 'weak') return replaceNow(o, f.classicalReason, f.quantum, f.classical);

  if (f.quantum === 'vulnerable') {
    if (o.purpose === 'authentication') return signatureTargets(o);
    if (o.purpose === 'key-establishment') return keyEstablishmentTargets(o);
    if (o.purpose === 'data-encryption') return pkeTargets();
    return unknownPurpose(o);
  }

  if (f.quantum === 'resistant' || f.quantum === 'hybrid') {
    if (o.algorithm === 'sntrup761x25519') {
      return advice({ action: 'retain', summary: 'Hybrid post-quantum SSH key exchange (sntrup761 with X25519). sntrup761 is not a NIST standard: prefer mlkem768x25519-sha256 (ML-KEM-768, FIPS 203) where both ends run OpenSSH 9.9 or later.', targets: ['mlkem768x25519-sha256'], references: [REF.fips203] });
    }
    const note = o.params.parameterSet === 'ML-KEM-512' ? ' NIST recommends ML-KEM-768 as the default parameter set.' : '';
    return advice({ action: 'retain', summary: `Already post-quantum (${o.params.parameterSet ?? o.algorithm}).${note}`, references: o.algorithm === 'ML-KEM' ? [REF.fips203] : o.algorithm === 'ML-DSA' ? [REF.fips204] : o.algorithm === 'SLH-DSA' ? [REF.fips205] : [] });
  }

  if (f.quantum === 'reduced') {
    if (o.algorithm === 'AES' && o.params.keySize && o.params.keySize < 256) {
      return advice({ action: 'retain', summary: `AES-${o.params.keySize} meets NIST PQC security category ${o.params.keySize === 128 ? 1 : 3}. CNSA 2.0 requires AES-256; see the policy result.`, references: [REF.nistTransitions] });
    }
    if (['SHA-224', 'SHA-512/224', 'SHA3-224'].includes(o.algorithm)) {
      return advice({ action: 'strengthen', summary: `${o.algorithm} gives 112-bit collision resistance; NIST has deprecated it and disallows it for new protection after 2030.`, targets: ['SHA-256', 'SHA-384'], references: [REF.nistTransitions] });
    }
    return advice({ action: 'retain', summary: 'Symmetric or hash primitive: quantum attacks give at most a quadratic speedup, and the parameters are adequate.', references: [REF.nistTransitions] });
  }

  return advice({ action: 'investigate', summary: `${o.algorithmRaw ?? o.algorithm} is not classified in the registry yet.`, expertReview: true });
}

export function purposeLabel(p: Purpose): string {
  return {
    authentication: 'signatures / authentication', 'key-establishment': 'key establishment', 'data-encryption': 'data encryption', integrity: 'integrity',
    'password-storage': 'password storage', 'key-derivation': 'key derivation', 'transport-security': 'TLS', 'non-security': 'non-security', unknown: 'unknown purpose',
  }[p];
}

/** Parameters for display after the algorithm name; a parameter set equal to that name is left out. */
export function paramsLabel(p: CryptoParams, algorithm?: string): string {
  const parts: string[] = [];
  if (p.parameterSet && p.parameterSet !== 'classical-groups' && p.parameterSet !== algorithm) parts.push(p.parameterSet);
  if (p.keySize) parts.push(`${p.keySize}-bit`);
  if (p.curve) parts.push(p.curve);
  if (p.mode) parts.push(p.mode.toUpperCase());
  if (p.padding) parts.push(p.padding.toUpperCase());
  if (p.hash) parts.push(p.hash);
  if (p.tlsMinVersion) parts.push(`min ${p.tlsMinVersion}`);
  if (p.tlsGroups?.length) parts.push(`groups ${p.tlsGroups.join(':')}`);
  if (p.iterations) parts.push(`${p.iterations.toLocaleString('en-US')} iterations`);
  return parts.join(', ');
}
