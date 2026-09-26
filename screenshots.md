# Cloud Security Scout Screenshot Checklist

- [x] Scan output in CloudWatch Logs
- [x] Public S3 finding | `Screenshot 2026-09-09 183711.png`
- [x] Security group SSH/RDP finding | `Screenshot 2026-09-09 183711.png`
- [x] IAM user without MFA finding | `Screenshot 2026-09-09 183711.png`
- [x] Unencrypted EBS volume finding | `Screenshot 2026-09-09 183711.png`
- [x] Public EBS snapshot finding | `Screenshot 2026-09-09 183711.png`
- [x] Vulnerable RDS test database in the AWS console | `Screenshot 2026-09-09 182852.png`
- [x] RDS detection in CloudWatch Logs
- [x] RDS finding saved in DynamoDB | `Screenshot 2026-09-09 183438.png`
- [ ] Received SNS notification
- [ ] Enabled EventBridge schedule with Lambda target
- [x] DynamoDB table with multiple findings | `Screenshot 2026-09-09 182451.png`

## Screenshots still to capture

- [ ] CloudWatch Logs showing Scout scan findings, including the RDS finding. **One screenshot may cover both CloudWatch items.**
- [ ] A received SNS notification for a serious finding.
- [ ] The enabled EventBridge schedule showing its Lambda target.