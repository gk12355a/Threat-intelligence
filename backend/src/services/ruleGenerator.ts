import { IocType } from '../security/iocNormalizer';
import { AppError } from '../utils/errors';

export type RuleFormat = 'sigma' | 'yara' | 'snort';

export interface RuleTargetIoc {
  value: string;
  defangedValue: string;
  type: IocType;
  verdict: string;
  riskScore: number | null;
}

export interface RuleGenerationContext {
  title: string;
  safeSlug: string;
  dateStr: string;
  iocs: RuleTargetIoc[];
  mitreIds: string[];
}

export interface RuleGenerationResult {
  type: string;
  filename: string;
  content: string;
  warning: string;
}

export interface RuleFormatStrategy {
  readonly format: string;
  generate(context: RuleGenerationContext): RuleGenerationResult;
}

export const RULE_SAMPLE_WARNING =
  'Rule mẫu — cần kiểm thử trước production (Sample template — validate & tune in staging before deploying).';

function sanitizeIdentifier(raw: string): string {
  return raw.replace(/[^a-zA-Z0-9_]/g, '_').replace(/_+/g, '_').slice(0, 48) || 'ioc_rule';
}

function escapeYaraString(val: string): string {
  return val.replace(/\\/g, '\\\\').replace(/"/g, '\\"');
}

function escapeSnortString(val: string): string {
  return val.replace(/[;"\\]/g, '').slice(0, 180);
}

export class SigmaRuleStrategy implements RuleFormatStrategy {
  public readonly format = 'sigma';

  generate({ title, safeSlug, dateStr, iocs, mitreIds }: RuleGenerationContext): RuleGenerationResult {
    const ips = iocs.filter((i) => i.type === 'IPV4' || i.type === 'IPV6').map((i) => i.value);
    const domains = iocs.filter((i) => i.type === 'DOMAIN').map((i) => i.value);
    const urls = iocs.filter((i) => i.type === 'URL').map((i) => i.value);
    const hashes = iocs
      .filter((i) => i.type === 'MD5' || i.type === 'SHA1' || i.type === 'SHA256')
      .map((i) => i.value);

    const lines: string[] = [
      `# ${RULE_SAMPLE_WARNING}`,
      `title: SentinelCTI - ${title}`,
      `id: sentinelcti-${safeSlug}`,
      `status: experimental`,
      `description: Auto-generated Sigma template from SentinelCTI indicators (${iocs.length} IOCs).`,
      `author: SentinelCTI`,
      `date: ${dateStr}`,
      `logsource:`,
      `  category: ${hashes.length > 0 && ips.length + domains.length + urls.length === 0 ? 'process_creation' : 'network_connection'}`,
      `detection:`,
    ];

    const condParts: string[] = [];
    if (ips.length > 0) {
      lines.push(`  selection_ip:`);
      lines.push(`    DestinationIp:`);
      for (const ip of ips) lines.push(`      - '${ip}'`);
      condParts.push('selection_ip');
    }
    if (domains.length > 0) {
      lines.push(`  selection_domain:`);
      lines.push(`    QueryName|contains:`);
      for (const d of domains) lines.push(`      - '${d}'`);
      condParts.push('selection_domain');
    }
    if (urls.length > 0) {
      lines.push(`  selection_url:`);
      lines.push(`    cs-uri|contains:`);
      for (const u of urls) lines.push(`      - '${u.replace(/'/g, "''")}'`);
      condParts.push('selection_url');
    }
    if (hashes.length > 0) {
      lines.push(`  selection_hash:`);
      lines.push(`    Hashes|contains:`);
      for (const h of hashes) lines.push(`      - '${h}'`);
      condParts.push('selection_hash');
    }
    if (condParts.length === 0) {
      lines.push(`  selection_placeholder:`);
      lines.push(`    Indicator: 'none'`);
      condParts.push('selection_placeholder');
    }
    lines.push(`  condition: ${condParts.join(' or ')}`);
    if (mitreIds.length > 0) {
      lines.push(`tags:`);
      for (const m of mitreIds) {
        lines.push(`  - attack.${m.toLowerCase()}`);
      }
    }
    lines.push(`level: high`);
    lines.push(`falsepositives:`);
    lines.push(`  - Shared CDN / NAT gateways (review before blocking)`);

    return {
      type: this.format,
      filename: `sentinelcti_${safeSlug}.yml`,
      content: lines.join('\n') + '\n',
      warning: RULE_SAMPLE_WARNING,
    };
  }
}

export class YaraRuleStrategy implements RuleFormatStrategy {
  public readonly format = 'yara';

  generate({ title, safeSlug, dateStr, iocs, mitreIds }: RuleGenerationContext): RuleGenerationResult {
    const ruleName = `SentinelCTI_${safeSlug}`;
    const stringLines: string[] = [];
    let idx = 1;
    for (const ioc of iocs) {
      stringLines.push(`        $s${idx} = "${escapeYaraString(ioc.value)}" nocase ascii wide`);
      idx++;
    }
    if (stringLines.length === 0) {
      stringLines.push(`        $placeholder = "sentinelcti_placeholder" ascii`);
    }
    const content = [
      `/* ${RULE_SAMPLE_WARNING} */`,
      `rule ${ruleName} {`,
      `    meta:`,
      `        author = "SentinelCTI"`,
      `        date = "${dateStr}"`,
      `        description = "Generated from ${escapeYaraString(title)}"`,
      `        mitre = "${escapeYaraString(mitreIds.join(','))}"`,
      `        status = "experimental"`,
      `    strings:`,
      ...stringLines,
      `    condition:`,
      `        any of them`,
      `}`,
      '',
    ].join('\n');

    return {
      type: this.format,
      filename: `sentinelcti_${safeSlug}.yar`,
      content,
      warning: RULE_SAMPLE_WARNING,
    };
  }
}

export class SnortRuleStrategy implements RuleFormatStrategy {
  public readonly format = 'snort';

  generate({ safeSlug, iocs }: RuleGenerationContext): RuleGenerationResult {
    const sidBase = 9000001;
    const ruleLines: string[] = [`# ${RULE_SAMPLE_WARNING}`];
    let offset = 0;
    for (const ioc of iocs) {
      const sid = sidBase + offset++;
      if (ioc.type === 'IPV4' || ioc.type === 'IPV6') {
        ruleLines.push(
          `alert ip any any -> ${ioc.value} any (msg:"SentinelCTI Match IP ${escapeSnortString(ioc.defangedValue)}"; sid:${sid}; rev:1;)`
        );
      } else if (ioc.type === 'DOMAIN') {
        ruleLines.push(
          `alert dns any any -> any 53 (msg:"SentinelCTI Match Domain ${escapeSnortString(ioc.defangedValue)}"; dns.query; content:"${escapeSnortString(ioc.value)}"; nocase; sid:${sid}; rev:1;)`
        );
      } else if (ioc.type === 'URL') {
        ruleLines.push(
          `alert http any any -> any any (msg:"SentinelCTI Match URL ${escapeSnortString(ioc.defangedValue)}"; http.uri; content:"${escapeSnortString(ioc.value.replace(/^https?:\/\/[^/]+/i, '') || ioc.value)}"; nocase; sid:${sid}; rev:1;)`
        );
      } else {
        ruleLines.push(
          `# Hash IOC (${ioc.type}) ${ioc.value} — enforce via EDR/YARA/file-store instead of packet signature`
        );
      }
    }
    if (iocs.length === 0) {
      ruleLines.push(`# No IOCs available for rule generation`);
    }

    return {
      type: this.format,
      filename: `sentinelcti_${safeSlug}.rules`,
      content: ruleLines.join('\n') + '\n',
      warning: RULE_SAMPLE_WARNING,
    };
  }
}

export class RuleGeneratorRegistry {
  private readonly strategies = new Map<string, RuleFormatStrategy>();

  register(strategy: RuleFormatStrategy): this {
    this.strategies.set(strategy.format.trim().toLowerCase(), strategy);
    return this;
  }

  get(format: string): RuleFormatStrategy {
    const key = format.trim().toLowerCase();
    const strategy = this.strategies.get(key);
    if (!strategy) {
      const supported = this.listFormats().join('|');
      throw new AppError(400, 'INVALID_RULE_TYPE', `Chỉ hỗ trợ type=${supported}.`);
    }
    return strategy;
  }

  listFormats(): string[] {
    return Array.from(this.strategies.keys());
  }

  generate(
    format: string,
    title: string,
    iocs: RuleTargetIoc[],
    mitreIds: string[] = []
  ): RuleGenerationResult {
    const strategy = this.get(format);
    const context: RuleGenerationContext = {
      title,
      safeSlug: sanitizeIdentifier(title.toLowerCase()),
      dateStr: new Date().toISOString().slice(0, 10).replace(/-/g, '/'),
      iocs,
      mitreIds,
    };
    return strategy.generate(context);
  }
}

export function createDefaultRuleGeneratorRegistry(): RuleGeneratorRegistry {
  return new RuleGeneratorRegistry()
    .register(new SigmaRuleStrategy())
    .register(new YaraRuleStrategy())
    .register(new SnortRuleStrategy());
}

export const defaultRuleGeneratorRegistry = createDefaultRuleGeneratorRegistry();

export function generateDetectionRule(
  format: RuleFormat,
  title: string,
  iocs: RuleTargetIoc[],
  mitreIds: string[] = []
): { type: RuleFormat; filename: string; content: string; warning: string } {
  const result = defaultRuleGeneratorRegistry.generate(format, title, iocs, mitreIds);
  return result as { type: RuleFormat; filename: string; content: string; warning: string };
}
