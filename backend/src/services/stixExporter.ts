import crypto from 'node:crypto';
import { IocType } from '../security/iocNormalizer';

export interface StixIocInput {
  id: number;
  value: string;
  defangedValue: string;
  type: IocType;
  riskScore: number | null;
  verdict: string;
  confidence: string;
  firstSeen: string;
  lastSeen: string;
  tags: string[];
  mitre: { id: string; name: string; tactic: string; description: string }[];
  relations: {
    entityId: number;
    entityName: string;
    entityType: 'MALWARE' | 'CAMPAIGN' | 'ACTOR';
    relationType: string;
  }[];
}

function stableStixId(prefix: string, seed: string): string {
  const hash = crypto.createHash('sha256').update(`${prefix}:${seed}`).digest('hex');
  // Deterministic UUIDv4-formatted string from hash
  const uuid = `${hash.slice(0, 8)}-${hash.slice(8, 12)}-4${hash.slice(13, 16)}-a${hash.slice(17, 20)}-${hash.slice(20, 32)}`;
  return `${prefix}--${uuid}`;
}

function escapeStixValue(val: string): string {
  return val.replace(/\\/g, '\\\\').replace(/'/g, "\\'");
}

function toStixPattern(ioc: StixIocInput): string {
  const esc = escapeStixValue(ioc.value);
  switch (ioc.type) {
    case 'IPV4':
      return `[ipv4-addr:value = '${esc}']`;
    case 'IPV6':
      return `[ipv6-addr:value = '${esc}']`;
    case 'DOMAIN':
      return `[domain-name:value = '${esc}']`;
    case 'URL':
      return `[url:value = '${esc}']`;
    case 'MD5':
      return `[file:hashes.MD5 = '${esc}']`;
    case 'SHA1':
      return `[file:hashes.'SHA-1' = '${esc}']`;
    case 'SHA256':
      return `[file:hashes.'SHA-256' = '${esc}']`;
  }
}

export function buildStix21Bundle(iocs: StixIocInput[]): Record<string, unknown> {
  const now = new Date().toISOString();
  const identityId = stableStixId('identity', 'sentinelcti-platform');
  const objects: Record<string, unknown>[] = [
    {
      type: 'identity',
      spec_version: '2.1',
      id: identityId,
      created: now,
      modified: now,
      name: 'SentinelCTI Platform',
      identity_class: 'system',
    },
  ];

  const addedObjects = new Set<string>([identityId]);

  for (const ioc of iocs) {
    const indicatorId = stableStixId('indicator', `${ioc.type}:${ioc.value}`);
    objects.push({
      type: 'indicator',
      spec_version: '2.1',
      id: indicatorId,
      created: ioc.firstSeen || now,
      modified: ioc.lastSeen || now,
      created_by_ref: identityId,
      name: `${ioc.type}: ${ioc.defangedValue}`,
      description: `Verdict: ${ioc.verdict}, Risk Score: ${ioc.riskScore ?? 'UNKNOWN'}, Confidence: ${ioc.confidence}`,
      pattern: toStixPattern(ioc),
      pattern_type: 'stix',
      valid_from: ioc.firstSeen || now,
      labels: [ioc.verdict.toLowerCase(), ...ioc.tags],
      confidence:
        ioc.confidence === 'HIGH' ? 85 : ioc.confidence === 'MEDIUM' ? 60 : ioc.confidence === 'LOW' ? 30 : 0,
    });

    for (const m of ioc.mitre) {
      const apId = stableStixId('attack-pattern', m.id);
      if (!addedObjects.has(apId)) {
        addedObjects.add(apId);
        objects.push({
          type: 'attack-pattern',
          spec_version: '2.1',
          id: apId,
          created: now,
          modified: now,
          name: m.name,
          description: m.description,
          external_references: [
            { source_name: 'mitre-attack', external_id: m.id },
          ],
        });
      }
      const relId = stableStixId('relationship', `${indicatorId}:indicates:${apId}`);
      if (!addedObjects.has(relId)) {
        addedObjects.add(relId);
        objects.push({
          type: 'relationship',
          spec_version: '2.1',
          id: relId,
          created: now,
          modified: now,
          relationship_type: 'indicates',
          source_ref: indicatorId,
          target_ref: apId,
        });
      }
    }

    for (const r of ioc.relations) {
      const stixType =
        r.entityType === 'MALWARE'
          ? 'malware'
          : r.entityType === 'CAMPAIGN'
            ? 'campaign'
            : 'threat-actor';
      const targetId = stableStixId(stixType, `${r.entityType}:${r.entityName}`);
      if (!addedObjects.has(targetId)) {
        addedObjects.add(targetId);
        objects.push({
          type: stixType,
          spec_version: '2.1',
          id: targetId,
          created: now,
          modified: now,
          name: r.entityName,
          ...(stixType === 'malware' ? { is_family: true } : {}),
        });
      }
      const relId = stableStixId('relationship', `${indicatorId}:${r.relationType}:${targetId}`);
      if (!addedObjects.has(relId)) {
        addedObjects.add(relId);
        objects.push({
          type: 'relationship',
          spec_version: '2.1',
          id: relId,
          created: now,
          modified: now,
          relationship_type: 'indicates',
          description: r.relationType,
          source_ref: indicatorId,
          target_ref: targetId,
        });
      }
    }
  }

  return {
    type: 'bundle',
    id: `bundle--${crypto.randomUUID()}`,
    objects,
  };
}
