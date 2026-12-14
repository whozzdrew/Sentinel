import PDFDocument from 'pdfkit';
import type { SecurityFinding, SeverityCounts } from '@sentinel/types';

export interface SecurityReportData {
  organizationName: string;
  scopeLabel: string;
  generatedAt: string;
  summary: SeverityCounts;
  findings: SecurityFinding[];
}

export function generateSecurityReportPdf(data: SecurityReportData): Promise<Buffer> {
  return new Promise((resolve, reject) => {
    const doc = new PDFDocument({ margin: 48, size: 'A4' });
    const chunks: Buffer[] = [];
    doc.on('data', (chunk: Buffer) => chunks.push(chunk));
    doc.on('end', () => resolve(Buffer.concat(chunks)));
    doc.on('error', reject);

    // Header
    doc.fontSize(20).fillColor('#0F172A').text('SENTINEL SECURITY REPORT');
    doc.moveDown(0.3);
    doc
      .fontSize(10)
      .fillColor('#475569')
      .text(`Organization: ${data.organizationName}`)
      .text(`Scope: ${data.scopeLabel}`)
      .text(`Generated: ${new Date(data.generatedAt).toUTCString()}`);

    doc.moveDown(1);
    doc.moveTo(48, doc.y).lineTo(547, doc.y).strokeColor('#CBD5E1').stroke();
    doc.moveDown(1);

    // Executive Summary
    doc.fontSize(14).fillColor('#0F172A').text('1. Executive Summary');
    doc.moveDown(0.4);
    doc
      .fontSize(10.5)
      .fillColor('#334155')
      .text(
        `This report summarizes ${data.summary.total} security finding(s) recorded by Sentinel for ${data.scopeLabel}. Automated scanning identifies known vulnerability patterns, exposed secrets, vulnerable dependencies, and configuration risks, and should be paired with ongoing peer review.`
      );

    doc.moveDown(0.8);
    doc.fontSize(11).fillColor('#0F172A').text('Severity Distribution:');
    doc.moveDown(0.3);
    doc
      .fontSize(10)
      .fillColor('#C81E1E')
      .text(`  Critical: ${data.summary.critical}`)
      .fillColor('#C2410C')
      .text(`  High: ${data.summary.high}`)
      .fillColor('#A16207')
      .text(`  Medium: ${data.summary.medium}`)
      .fillColor('#1D4ED8')
      .text(`  Low: ${data.summary.low}`)
      .fillColor('#475569')
      .text(`  Info: ${data.summary.info}`);

    doc.moveDown(1.2);

    // Detailed Findings
    doc.fontSize(14).fillColor('#0F172A').text('2. Detailed Findings');
    doc.moveDown(0.5);

    if (data.findings.length === 0) {
      doc
        .fontSize(10.5)
        .fillColor('#475569')
        .text('No security findings recorded for the selected scope.');
    } else {
      data.findings.slice(0, 60).forEach((f, idx) => {
        if (doc.y > 700) doc.addPage();
        doc
          .fontSize(11)
          .fillColor('#0F172A')
          .text(`${idx + 1}. [${f.severity.toUpperCase()}] ${f.title}`);
        doc
          .fontSize(9.5)
          .fillColor('#475569')
          .text(
            `Rule: ${f.ruleId}${f.cweId ? ` | ${f.cweId}` : ''}${f.owaspCategory ? ` | ${f.owaspCategory}` : ''} | Status: ${f.status}`
          )
          .text(`Location: ${f.location.filePath}:${f.location.startLine}`);
        doc.moveDown(0.2);
        doc.fontSize(9.5).fillColor('#1E293B').text(`Impact: ${f.impact}`);
        doc.fontSize(9.5).fillColor('#0F4C81').text(`Remediation: ${f.remediation}`);
        doc.moveDown(0.7);
      });
    }

    doc.end();
  });
}
