# GitLab CI/CD Integration

This guide explains how to integrate ISNAD Scanner into your GitLab CI/CD pipeline to automatically scan for malicious patterns in AI skills and code.

## Overview

The ISNAD Scanner GitLab CI template automatically:
- Clones the latest ISNAD scanner
- Scans your configured target files
- Outputs results in SARIF format compatible with GitLab Security Dashboard
- Fails the pipeline if critical findings are detected (configurable)

## Prerequisites

- GitLab CI/CD enabled for your repository
- Node.js 18+ (provided by the CI image)

## Quick Start

Add this to your project's `.gitlab-ci.yml`:

```yaml
include:
  - remote: 'https://raw.githubusercontent.com/counterspec/isnad/main/.gitlab-ci.yml'

isnad-scan:
  variables:
    # Configure which files to scan
    ISNAD_SCAN_TARGETS: "./ai-skills/**/*.js ./prompts/**/*.md"
```

## Configuration Options

| Variable | Description | Default |
|----------|-------------|---------|
| `ISNAD_SCAN_TARGETS` | Glob pattern for files to scan | `./**/*.js ./**/*.ts` |
| `ISNAD_FAIL_ON_CRITICAL` | Fail pipeline if critical findings found | `true` |
| `ISNAD_OUTPUT_FORMAT` | Output format: `sarif` or `json` | `sarif` |

### Example Configuration

```yaml
include:
  - remote: 'https://raw.githubusercontent.com/counterspec/isnad/main/.gitlab-ci.yml'

isnad-scan:
  stage: security
  variables:
    ISNAD_SCAN_TARGETS: "./src/**/*.ts ./plugins/**/*.js"
    ISNAD_FAIL_ON_CRITICAL: "true"
    ISNAD_OUTPUT_FORMAT: "sarif"
  # Only run on main branch and merge requests
  only:
    - main
    - merge_requests
```

## Viewing Results

### Security Dashboard Integration

When using SARIF output (default), GitLab automatically imports the results into the **Security Dashboard**:

1. Go to your project in GitLab
2. Navigate to **Security & Compliance > Security Dashboard**
3. You'll see ISNAD scan results alongside other security scanners

### Artifact Download

Scan results are always available as pipeline artifacts:
1. Go to your pipeline
2. Click on the **isnad-scan** job
3. Download the `isnad-scan-results.sarif` or `isnad-scan-results.json` artifact

## Example Pipeline

Here's a complete example with multiple stages:

```yaml
stages:
  - build
  - test
  - security
  - deploy

build:
  stage: build
  script:
    - npm install
    - npm run build

test:
  stage: test
  script:
    - npm test

include:
  - remote: 'https://raw.githubusercontent.com/counterspec/isnad/main/.gitlab-ci.yml'

isnad-scan:
  variables:
    ISNAD_SCAN_TARGETS: "./ai-skills/**/*.js"
  needs: [build]

deploy:
  stage: deploy
  script:
    - echo "Deploying..."
  only:
    - main
```

## What it Detects

The scanner detects malicious patterns commonly found in compromised AI skills:

| Severity | Examples |
|----------|----------|
| **Critical** | Dynamic code execution (`eval`, `Function`), shell command execution, credential/keychain access |
| **High** | Data exfiltration, sensitive file reads (`.env`, `.ssh`), cryptocurrency mining |
| **Medium** | Environment variable access, suspicious obfuscation |
| **Low** | Minor suspicious patterns, unusual Unicode sequences |

## Troubleshooting

### "No such file or directory" on scan targets
- Check your glob pattern - GitLab CI runs from the repository root
- Use quotes around patterns that contain wildcards: `"./skills/**/*.js"`

### Slow scan
- Be more specific with your scan targets to avoid scanning `node_modules`:
  ```yaml
  ISNAD_SCAN_TARGETS: "./src/**/*.js !./**/node_modules/**"
  ```

### False positives
- ISNAD scanner is designed for AI agent skills. If you're getting false positives on legitimate code, you can:
  - Set `ISNAD_FAIL_ON_CRITICAL: "false"` to allow the pipeline to continue
  - Review the findings in the Security Dashboard manually

## Advanced Usage

### Custom Scanner Version

To use a specific version of the scanner, modify the clone step:

```yaml
include:
  - local: '.gitlab-ci.yml'

isnad-scan:
  before_script:
    - apk add --no-cache git npm
    - cd /tmp
    - git clone --depth 1 --branch v0.2.0 https://github.com/counterspec/isnad.git
    - cd isnad/scanner
    - npm install
    - npm run build
```

### On-Premise GitLab

This template works with both GitLab.com and self-managed GitLab instances. Make sure your instance has:
- Artifacts enabled
- Security Dashboard feature available (GitLab Ultimate or Gold for dependency scanning features)

## More Information

- [ISNAD Scanner README](../scanner/README.md)
- [Bounty Program](https://isnad.md/bounties)
- [Security Documentation](../SECURITY.md)
