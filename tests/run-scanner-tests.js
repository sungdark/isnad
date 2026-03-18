// Test runner for obfuscated exfiltration detection
const fs = require('fs');
const path = require('path');
const { analyzeContent } = require('../scanner/dist/analyzer');

const testDirs = [
  { dir: 'tests/fixtures/malicious/obfuscated-exfil', expectedMinRisk: 'medium', description: 'Malicious obfuscated exfiltration' },
  { dir: 'tests/fixtures/benign', expectedMaxRisk: 'medium', description: 'Benign obfuscation' },
];

let totalPassed = 0;
let totalFailed = 0;

console.log('Running obfuscated exfiltration detection tests\n');

for (const { dir, expectedRisk, expectedMinRisk, expectedMaxRisk, description } of testDirs) {
  console.log(`\n=== ${description} (${dir}) ===`);
  const files = fs.readdirSync(dir).filter(f => f.endsWith('.js') || f.endsWith('.ts'));
  
  for (const file of files) {
    const content = fs.readFileSync(path.join(dir, file), 'utf8');
    const result = analyzeContent(content);
    
    console.log(`\n${file}:`);
    console.log(`  Risk Level: ${result.riskLevel} (score: ${result.riskScore})`);
    console.log(`  Findings: ${result.summary.total} (${result.summary.critical} critical, ${result.summary.high} high, ${result.summary.medium} medium)`);
    
    const obfuscatedExfilCount = result.findings.filter(f => f.category === 'obfuscated_exfiltration').length;
    console.log(`  Obfuscated exfiltration findings: ${obfuscatedExfilCount}`);
    
    if (result.findings.length > 0) {
      console.log(`  Patterns matched: ${result.findings.map(f => f.patternId).join(', ')}`);
    }
    
    let passed = false;
    if (expectedRisk) {
      passed = result.riskLevel === expectedRisk || result.riskScore >= (expectedRisk === 'critical' ? 100 : 60);
    } else if (expectedMinRisk) {
      const riskOrder = ['clean', 'low', 'medium', 'high', 'critical'];
      passed = riskOrder.indexOf(result.riskLevel) >= riskOrder.indexOf(expectedMinRisk);
    } else if (expectedMaxRisk) {
      const riskOrder = ['clean', 'low', 'medium', 'high', 'critical'];
      passed = riskOrder.indexOf(result.riskLevel) <= riskOrder.indexOf(expectedMaxRisk);
    }
    
    console.log(`  Result: ${passed ? '✅ PASS' : '❌ FAIL'}`);
    passed ? totalPassed++ : totalFailed++;
  }
}

console.log(`\n\n=== Test Summary ===`);
console.log(`Total: ${totalPassed + totalFailed}, Passed: ${totalPassed}, Failed: ${totalFailed}`);

process.exit(totalFailed > 0 ? 1 : 0);
