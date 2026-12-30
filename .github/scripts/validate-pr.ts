import { promises as fs, readFileSync } from "fs";
import path from "path";

// --- Environment Variables ---

const PR_AUTHOR = process.env.PR_AUTHOR || "";
const PR_AUTHOR_TYPE = process.env.PR_AUTHOR_TYPE || "User";
const GITHUB_TOKEN = process.env.GITHUB_TOKEN || "";
const WORKSPACE_PATH = process.env.GITHUB_WORKSPACE || process.cwd();
const PR_NUMBER = process.env.PR_NUMBER || "";
const REPOSITORY = process.env.GITHUB_REPOSITORY || "";

// 파일 목록은 개행 구분이다. 공백으로 자르면 유니코드 공백이 든
// 파일명(records/"y\u2006t\u2006k.json")이 쪼개진다.
const ADDED_FILES = (process.env.ADDED_FILES || "").split(/\r?\n/).filter(Boolean);
const MODIFIED_FILES = (process.env.MODIFIED_FILES || "").split(/\r?\n/).filter(Boolean);
const DELETED_FILES = (process.env.DELETED_FILES || "").split(/\r?\n/).filter(Boolean);

// --- Constants ---

// reserved.json 이 예약 이름의 단일 기준이다. 스크립트는 base 브랜치 체크아웃에서
// 실행되므로 PR 이 이 목록을 바꿔 자기 등록을 통과시킬 수 없다.
interface ReservedFile {
  tiers: Record<string, { names?: Array<string | { name: string }>; groups?: Record<string, string[]> }>;
}

function loadReservedNames(): string[] {
  const file = path.join(__dirname, "..", "..", "reserved.json");
  const reserved = JSON.parse(readFileSync(file, "utf8")) as ReservedFile;
  const names: string[] = [];
  for (const tier of Object.values(reserved.tiers)) {
    for (const entry of tier.names ?? []) names.push(typeof entry === "string" ? entry : entry.name);
    for (const group of Object.values(tier.groups ?? {})) names.push(...group);
  }
  return names;
}

// reserved.json 이전부터 막던 이름. 새로 등록하는 것만 막는다.
const LEGACY_BLACKLISTED_SUBDOMAINS = [
  "sync", "blog", "tunnel", "papers", "contact", "scheme",
  "docs", "status", "dashboard", "assets", "dev",
  "_github-challenge-is-an-ai", "_github-challenge-is-an-ai-org",
];

const BLACKLISTED_SUBDOMAINS = new Set(
  [...loadReservedNames(), ...LEGACY_BLACKLISTED_SUBDOMAINS].map((n) => n.toLowerCase()),
);

/** `admin` 과 `x.admin` 은 둘 다 admin.is-an.ai 아래에 있다. */
function isReservedName(name: string): boolean {
  const lower = name.toLowerCase();
  const topLabel = lower.split(".").pop() ?? lower;
  return BLACKLISTED_SUBDOMAINS.has(lower) || BLACKLISTED_SUBDOMAINS.has(topLabel);
}

// 구 org 봇 2개는 남겨 둔다 — 이전 전에 열린 PR 이 아직 있을 수 있다.
const BOT_AUTHORS = [
  "is-an-ai-org-bot[bot]",
  "is-an-ai-bot[bot]",
  "is-an.ai[bot]",
];
const NOREPLY_PATTERNS = [/@noreply\.com$/i, /@users\.noreply\.github\.com$/i];

const IPV4_REGEX = /^(?:(?:25[0-5]|2[0-4]\d|[01]?\d\d?)\.){3}(?:25[0-5]|2[0-4]\d|[01]?\d\d?)$/;
const IPV6_REGEX = /^([0-9a-fA-F]{1,4}:){7}[0-9a-fA-F]{1,4}$|^([0-9a-fA-F]{1,4}:){1,7}:|^([0-9a-fA-F]{1,4}:){1,6}:[0-9a-fA-F]{1,4}$|^([0-9a-fA-F]{1,4}:){1,5}(:[0-9a-fA-F]{1,4}){1,2}$|^([0-9a-fA-F]{1,4}:){1,4}(:[0-9a-fA-F]{1,4}){1,3}$|^([0-9a-fA-F]{1,4}:){1,3}(:[0-9a-fA-F]{1,4}){1,4}$|^([0-9a-fA-F]{1,4}:){1,2}(:[0-9a-fA-F]{1,4}){1,5}$|^[0-9a-fA-F]{1,4}:((:[0-9a-fA-F]{1,4}){1,6})$|^:((:[0-9a-fA-F]{1,4}){1,7}|:)$/;
const DOMAIN_REGEX = /^[a-zA-Z0-9]([a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?(\.[a-zA-Z0-9]([a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?)*$/;
// _{vendor}.{subdomain}. The vendor label may contain hyphens:
// _railway-verify, _cf-custom-hostname, _github-pages-challenge-{user}, _acme-challenge.
const VENDOR_PATTERN = /^_([a-z0-9]+(?:-[a-z0-9]+)*)\.[a-z0-9][a-z0-9.-]*$/;
const DKIM_PATTERN = /^(.+)\._domainkey\.(.+)$/i;

// 누구나 경로 아래에 파일을 올릴 수 있는 공용 호스트. 여기를 CNAME 으로 가리키면
// 레코드 소유자와 무관하게 아무 GitHub 사용자의 업로드가 *.is-an.ai 주소로 보인다
// (Netcraft 93584398: 2.is-an.ai -> github.com 릴리스의 악성 MSI).
// 정당한 설정은 항상 사용자별 호스트(<user>.github.io 등)를 가리키므로 막아도 잃는 게 없다.
const SHARED_HOST_TARGETS = [
  "github.com", "www.github.com", "gist.github.com", "codeload.github.com",
  "raw.githubusercontent.com", "objects.githubusercontent.com", "githubusercontent.com",
  "github.io", "gitlab.com", "www.gitlab.com", "bitbucket.org",
];

// --- Types ---

interface MxRecordValue {
  priority: number;
  exchange: string;
}

interface RecordDefinition {
  type: string;
  value: string | MxRecordValue;
}

interface RecordFileContent {
  description?: string;
  owner: {
    github_username?: string;
    email: string;
  };
  record: RecordDefinition[];
}

interface ValidationError {
  file: string;
  message: string;
}

// --- GitHub API ---

// GITHUB_API_URL is set by GitHub Actions; tests point it at a local server.
const GITHUB_API = (process.env.GITHUB_API_URL || "https://api.github.com").replace(/\/$/, "");

async function githubGet(urlPath: string): Promise<any> {
  const res = await fetch(`${GITHUB_API}${urlPath}`, {
    headers: {
      "User-Agent": "is-an-ai-ci",
      Accept: "application/vnd.github+json",
      ...(GITHUB_TOKEN ? { Authorization: `Bearer ${GITHUB_TOKEN}` } : {}),
    },
  });
  const data = await res.text();
  if (!res.ok) {
    throw new Error(`GitHub API ${res.status}: ${data}`);
  }
  return JSON.parse(data);
}

/**
 * Emails the PR author has proven to own.
 *
 * - The public profile email: GitHub only lets a verified address be public.
 * - Commit author emails, but only from commits GitHub links to the PR author's
 *   account. GitHub links a commit to an account only when the author email is
 *   a verified address of that account, so a commit with a spoofed
 *   `git commit --author` email is linked to someone else (or nobody) and
 *   ignored. The raw `%ae` from `git log` is attacker-controlled and never
 *   trusted.
 */
async function getPrAuthorEmails(): Promise<string[]> {
  if (!PR_AUTHOR) return [];

  const emails: string[] = [];
  const add = (email: string | null | undefined) => {
    const lower = (email || "").toLowerCase();
    if (lower && !isNoreplyEmail(lower) && !emails.includes(lower)) emails.push(lower);
  };

  try {
    const user = await githubGet(`/users/${encodeURIComponent(PR_AUTHOR)}`);
    add(user.email);
  } catch (e) {
    console.warn(`Warning: Failed to fetch GitHub profile for ${PR_AUTHOR}`);
  }

  if (PR_NUMBER && REPOSITORY) {
    try {
      for (let page = 1; page <= 3; page++) {
        const commits = await githubGet(
          `/repos/${REPOSITORY}/pulls/${encodeURIComponent(PR_NUMBER)}/commits?per_page=100&page=${page}`,
        );
        if (!Array.isArray(commits) || commits.length === 0) break;
        for (const commit of commits) {
          if (commit.author?.login?.toLowerCase() === PR_AUTHOR.toLowerCase()) {
            add(commit.commit?.author?.email);
          }
        }
        if (commits.length < 100) break;
      }
    } catch (e) {
      console.warn(`Warning: Failed to fetch commits of PR #${PR_NUMBER}`);
    }
  }

  return emails;
}

// --- Validation Helpers ---

function isNoreplyEmail(email: string): boolean {
  return NOREPLY_PATTERNS.some((p) => p.test(email));
}

// Only our own GitHub Apps skip the email ownership check. Anyone can create a
// GitHub App, so "the author is a Bot" alone proves nothing.
function isBotAuthor(): boolean {
  return PR_AUTHOR_TYPE === "Bot" && BOT_AUTHORS.includes(PR_AUTHOR);
}

function getSubdomainFromFilename(filePath: string): string {
  return path.basename(filePath, ".json");
}

function isVendorSubdomain(name: string): boolean {
  return VENDOR_PATTERN.test(name);
}

// checkReserved 는 새로 추가하는 파일에만 켠다. 예약 목록보다 먼저 등록된 이름
// (reserved.json known_conflicts) 의 소유자는 계속 레코드를 고칠 수 있어야 한다.
function validateSubdomainName(name: string, checkReserved: boolean): string | null {
  if (name === "schema") return null; // skip schema.json

  const dkim = name.match(DKIM_PATTERN);
  if (dkim) {
    const label = /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/i;
    if (
      `${name}.is-an.ai`.length > 253 ||
      dkim[1].split(".").some((part) => !label.test(part))
    ) {
      return "Invalid DKIM selector";
    }
    return validateBaseSubdomainName(dkim[2], checkReserved);
  }

  // Vendor subdomain pattern
  if (name.startsWith("_")) {
    if (!isVendorSubdomain(name)) {
      return `Invalid vendor subdomain format. Expected _{vendor}.{subdomain}.`;
    }
    // Validate the base part
    const basePart = name.replace(/^_[a-z0-9-]+\./i, "");
    return validateBaseSubdomainName(basePart, checkReserved);
  }

  return validateBaseSubdomainName(name, checkReserved);
}

function validateBaseSubdomainName(name: string, checkReserved: boolean): string | null {
  if (name.length < 1) return "Subdomain name is too short";
  if (name.length > 63) return "Subdomain name is too long";
  if (name.includes(" ")) return "Subdomain name cannot contain spaces";
  if (name.startsWith("-") || name.endsWith("-")) return "Cannot start or end with hyphen";
  if (name.startsWith(".") || name.endsWith(".")) return "Cannot start or end with dot";
  if (name.includes("..")) return "Cannot contain consecutive dots";
  if (name.includes("_")) return "Cannot contain underscores";

  const labels = name.split(".");
  const labelRegex = /^[a-z0-9](?:[a-z0-9-]*[a-z0-9])?$/;
  for (const label of labels) {
    if (!labelRegex.test(label.toLowerCase())) {
      return `Invalid label "${label}" — only letters, numbers, and hyphens allowed`;
    }
  }

  if (checkReserved && isReservedName(name)) {
    return "Subdomain name is reserved";
  }

  return null; // valid
}

function validateRecord(record: RecordDefinition, txtOnly: boolean): string | null {
  if (!record.type || !record.value) {
    return "Record must have type and value";
  }

  const type = record.type.toUpperCase();
  const validTypes = ["A", "AAAA", "CNAME", "MX", "TXT"];
  if (!validTypes.includes(type)) {
    return `Unsupported record type: ${type}`;
  }

  if (txtOnly && type !== "TXT") {
    return `Verification subdomains only support TXT records, got ${type}`;
  }

  if (type === "MX") {
    if (typeof record.value !== "object" || !("priority" in record.value) || !("exchange" in record.value)) {
      return "MX record must have priority and exchange fields";
    }
    const mx = record.value as MxRecordValue;
    if (typeof mx.priority !== "number" || mx.priority < 0 || mx.priority > 65535) {
      return "MX priority must be 0-65535";
    }
    if (!DOMAIN_REGEX.test(mx.exchange)) {
      return "MX exchange must be a valid domain";
    }
    return null;
  }

  if (typeof record.value !== "string") {
    return `${type} record value must be a string`;
  }

  switch (type) {
    case "A":
      if (!IPV4_REGEX.test(record.value)) return "A record must be a valid IPv4 address";
      break;
    case "AAAA":
      if (!IPV6_REGEX.test(record.value)) return "AAAA record must be a valid IPv6 address";
      break;
    case "CNAME":
      if (!DOMAIN_REGEX.test(record.value)) return "CNAME record must be a valid domain";
      if (SHARED_HOST_TARGETS.includes(record.value.toLowerCase().replace(/\.$/, ""))) {
        return `CNAME cannot point to shared host ${record.value} — use your own host (e.g. <user>.github.io)`;
      }
      break;
    case "TXT":
      if (record.value.length > 255) return "TXT record value cannot exceed 255 characters";
      break;
  }

  return null;
}

async function validateFileContent(
  content: RecordFileContent,
  filePath: string,
  isAdded: boolean,
): Promise<string[]> {
  const errors: string[] = [];
  const subdomain = getSubdomainFromFilename(filePath);
  const dkim = subdomain.match(DKIM_PATTERN);
  const txtOnly = isVendorSubdomain(subdomain) || dkim !== null;

  // Validate subdomain name
  const nameError = validateSubdomainName(subdomain, isAdded);
  if (nameError) {
    errors.push(`Subdomain name "${subdomain}": ${nameError}`);
  }

  // Validate owner
  if (!content.owner) {
    errors.push("Missing owner field");
    return errors;
  }
  if (!content.owner.email) {
    errors.push("Missing owner.email");
  } else if (isNoreplyEmail(content.owner.email)) {
    errors.push(
      `owner.email "${content.owner.email}" is a noreply address. ` +
      `Please use a real email address. We may contact you about domain maintenance.`
    );
  }

  // DKIM and vendor records are published under the parent subdomain
  // (zmail._domainkey.{X}, _dmarc.{X}, _atproto.{X}), so only the parent's owner may add them.
  const parentName = dkim
    ? dkim[2]
    : isVendorSubdomain(subdomain)
      ? subdomain.replace(/^_[a-z0-9-]+\./i, "")
      : null;
  if (parentName && !nameError && content.owner.email) {
    const parent = await loadBaseFile(`records/${parentName}.json`);
    if (
      parent.status !== "ok" ||
      !parent.content.owner?.email ||
      parent.content.owner.email.toLowerCase() !== content.owner.email.toLowerCase()
    ) {
      errors.push(
        `${dkim ? "DKIM" : "Vendor"} record must have the same owner as an existing parent subdomain`
      );
    }
  }

  // Validate description
  if (content.description !== undefined && typeof content.description === "string" && content.description.length > 100) {
    errors.push("Description exceeds 100 characters");
  }

  // Validate records
  if (!content.record || !Array.isArray(content.record)) {
    errors.push("Missing or invalid record array");
    return errors;
  }
  if (content.record.length === 0) {
    errors.push("At least one record is required");
  }
  if (content.record.length > 10) {
    errors.push("Maximum 10 records allowed");
  }

  const seen = new Set<string>();
  for (let i = 0; i < content.record.length; i++) {
    const recordError = validateRecord(content.record[i], txtOnly);
    if (recordError) {
      errors.push(`Record ${i + 1}: ${recordError}`);
      continue;
    }
    const record = content.record[i];
    const value = typeof record.value === "string"
      ? record.value
      : [record.value.priority, record.value.exchange];
    const key = JSON.stringify([record.type.toUpperCase(), value]);
    if (seen.has(key)) {
      errors.push(`Record ${i + 1}: Duplicate DNS record`);
    }
    seen.add(key);
  }

  return errors;
}

// --- File Loading ---

async function loadJsonFile(filePath: string): Promise<RecordFileContent | null> {
  try {
    const fullPath = path.join(WORKSPACE_PATH, filePath);
    const content = await fs.readFile(fullPath, "utf-8");
    return JSON.parse(content) as RecordFileContent;
  } catch (e) {
    return null;
  }
}

/**
 * base 브랜치에 있는 해당 파일의 원본 내용.
 *
 * 예전에는 실패를 전부 null 로 뭉개서 "base 에 파일이 없음"과
 * "git 이 실패함"이 구분되지 않았다. 그 결과 git 이 어떤 이유로든 실패하면
 * owner.email 소유권 검사 블록이 통째로 스킵되는 fail-open 이 됐다.
 */
type BaseFileResult =
  | { status: "ok"; content: RecordFileContent }
  | { status: "absent" }
  | { status: "error"; message: string };

async function loadBaseFile(filePath: string): Promise<BaseFileResult> {
  const { execFileSync } = await import("child_process");

  let raw: string;
  try {
    raw = execFileSync("git", ["show", `HEAD:${filePath}`], {
      encoding: "utf-8",
      cwd: WORKSPACE_PATH,
      stdio: ["ignore", "pipe", "pipe"],
    });
  } catch (e: any) {
    const stderr = String(e?.stderr || "");
    // git 은 "경로가 존재하지 않음"도 비정상 종료로 알린다. 이건 정상적인 '없음'.
    if (/does not exist|exists on disk, but not in|unknown revision|path .* does not exist/i.test(stderr)) {
      return { status: "absent" };
    }
    return { status: "error", message: stderr.trim() || String(e?.message || e) };
  }

  try {
    return { status: "ok", content: JSON.parse(raw) as RecordFileContent };
  } catch (e: any) {
    return { status: "error", message: `base JSON 파싱 실패: ${e?.message || e}` };
  }
}

// --- Main Validation Logic ---

async function validatePR(): Promise<void> {
  console.log("=== PR Validation ===");
  console.log(`PR Author: ${PR_AUTHOR} (${PR_AUTHOR_TYPE})`);
  console.log(`Added: ${ADDED_FILES.length}, Modified: ${MODIFIED_FILES.length}, Deleted: ${DELETED_FILES.length}`);

  const errors: ValidationError[] = [];
  const skipEmailCheck = isBotAuthor();

  if (skipEmailCheck) {
    console.log("Bot author detected — skipping email ownership checks");
  }

  // Get PR author's verified emails
  let authorEmails: string[] = [];
  if (!skipEmailCheck) {
    authorEmails = await getPrAuthorEmails();
    console.log(`PR author emails: ${authorEmails.length > 0 ? authorEmails.join(", ") : "(none found)"}`);
  }

  // Validate ADDED files
  for (const file of ADDED_FILES) {
    const content = await loadJsonFile(file);
    if (!content) {
      errors.push({ file, message: "Failed to parse JSON" });
      continue;
    }

    const contentErrors = await validateFileContent(content, file, true);
    for (const err of contentErrors) {
      errors.push({ file, message: err });
    }

    // Email ownership check
    if (!skipEmailCheck && content.owner?.email) {
      const ownerEmail = content.owner.email.toLowerCase();
      if (authorEmails.length === 0) {
        errors.push({
          file,
          message:
            `Cannot verify email ownership: no public email found for @${PR_AUTHOR}. ` +
            `Set your public email at https://github.com/settings/profile or use the website at https://is-an.ai`,
        });
      } else if (!authorEmails.includes(ownerEmail)) {
        errors.push({
          file,
          message:
            `owner.email "${content.owner.email}" does not match PR author @${PR_AUTHOR}'s email. ` +
            `Expected one of: ${authorEmails.join(", ")}`,
        });
      }
    }
  }

  // Validate MODIFIED files
  for (const file of MODIFIED_FILES) {
    const content = await loadJsonFile(file);
    if (!content) {
      errors.push({ file, message: "Failed to parse JSON" });
      continue;
    }

    const contentErrors = await validateFileContent(content, file, false);
    for (const err of contentErrors) {
      errors.push({ file, message: err });
    }

    // Load base version to check ownership
    const base = await loadBaseFile(file);

    // MODIFIED 라면 base 에 반드시 존재해야 한다. 못 읽었다면 소유권을 확인할 수
    // 없다는 뜻이므로, 조용히 통과시키지 말고 검증을 실패시킨다.
    if (base.status !== "ok") {
      errors.push({
        file,
        message:
          base.status === "absent"
            ? "base 브랜치에 파일이 없는데 수정으로 분류됐습니다. 소유권을 검증할 수 없습니다."
            : `base 버전을 읽지 못해 소유권을 검증할 수 없습니다: ${base.message}`,
      });
      continue;
    }
    const baseContent = base.content;

    if (!skipEmailCheck && baseContent?.owner?.email) {
      // Prevent changing owner.email (domain theft prevention)
      if (content.owner?.email && content.owner.email.toLowerCase() !== baseContent.owner.email.toLowerCase()) {
        errors.push({
          file,
          message: `owner.email cannot be changed. Original: "${baseContent.owner.email}", new: "${content.owner.email}"`,
        });
      }

      // Verify PR author owns this domain
      const ownerEmail = baseContent.owner.email.toLowerCase();
      if (authorEmails.length > 0 && !authorEmails.includes(ownerEmail)) {
        errors.push({
          file,
          message:
            `You don't have permission to modify this domain. ` +
            `owner.email "${baseContent.owner.email}" does not match @${PR_AUTHOR}'s email.`,
        });
      } else if (authorEmails.length === 0) {
        errors.push({
          file,
          message:
            `Cannot verify ownership: no public email found for @${PR_AUTHOR}. ` +
            `Set your public email at https://github.com/settings/profile or use the website.`,
        });
      }
    }
  }

  // Validate DELETED files
  for (const file of DELETED_FILES) {
    if (!skipEmailCheck) {
      const base = await loadBaseFile(file);
      if (base.status === "error") {
        errors.push({
          file,
          message: `base 버전을 읽지 못해 삭제 권한을 검증할 수 없습니다: ${base.message}`,
        });
        continue;
      }
      const baseContent = base.status === "ok" ? base.content : null;
      if (baseContent?.owner?.email) {
        const ownerEmail = baseContent.owner.email.toLowerCase();
        if (authorEmails.length > 0 && !authorEmails.includes(ownerEmail)) {
          errors.push({
            file,
            message:
              `You don't have permission to delete this domain. ` +
              `owner.email "${baseContent.owner.email}" does not match @${PR_AUTHOR}'s email.`,
          });
        } else if (authorEmails.length === 0) {
          errors.push({
            file,
            message:
              `Cannot verify ownership: no public email found for @${PR_AUTHOR}. ` +
              `Set your public email at https://github.com/settings/profile or use the website.`,
          });
        }
      }
    }
  }

  // Report results
  if (errors.length === 0) {
    console.log("\n✓ All validations passed!");
    return;
  }

  console.log(`\n✗ ${errors.length} validation error(s) found:\n`);
  for (const { file, message } of errors) {
    // GitHub Actions annotation format
    console.log(`::error file=${file}::${message}`);
    console.log(`  ${file}: ${message}`);
  }

  process.exit(1);
}

// --- Run ---
validatePR().catch((err) => {
  console.error("Unexpected error during validation:", err);
  process.exit(1);
});
