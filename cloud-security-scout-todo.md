# Cloud Security Scout --- To-Do List

## Phase 1 --- AWS setup

-   [x] Create AWS account
-   [x] Set up AWS billing/budget alert
-   [x] Create `cloud-security-scout` IAM user
-   [x] Give it `SecurityAudit` permissions
-   [x] Create access credentials
-   [x] Install AWS CLI
-   [x] Configure AWS CLI
-   [x] Verify authentication with `sts get-caller-identity`

## Phase 2 --- Python project setup

-   [x] Create `cloud-security-scout` project folder
-   [x] Open it in VS Code
-   [x] Create `project.py`
-   [x] Create a Python virtual environment
-   [x] Install `boto3`
-   [x] Create `requirements.txt`
-   [x] Create Git repository
-   [x] Create GitHub repository
-   [x] Add `.gitignore` so credentials/secrets **never get committed**

## Phase 3 --- Build the basic scanner

-   [x] Connect Python to AWS using Boto3
-   [x] Retrieve/list S3 buckets
-   [x] Retrieve EC2 security groups
-   [x] Turn each security check into its own function

## Phase 4 --- Actual security checks

-   [x] Detect publicly accessible S3 buckets
-   [x] Detect security groups exposing sensitive ports to the internet
-   [x] Assign findings a severity, such as `CRITICAL`, `HIGH`,
    `MEDIUM`, etc.
-   [x] Produce a readable scan report

At this point, you have a functioning **Cloud Security Scout**.

## Phase 5 --- Automation

-   [x] Move/run the scanner using AWS Lambda
-   [x] Schedule scans with EventBridge
-   [x] Store scan findings in DynamoDB
-   [x] Add SNS notifications for serious findings
-   [x] Verify scheduled scans actually work

## Phase 6 --- Expand it

-   [x] Check for IAM users without MFA
-   [x] Check EBS volume encryption
-   [x] Add other security checks you think are worthwhile
-   [x] Handle AWS/API errors properly
-   [x] Improve severity/prioritization logic

## Phase 7 --- Add RDS detection

- [x] Create temporary real RDS test databases
- [x] Retrieve RDS databases
- [x] Detect RDS databases without encryption at rest
- [x] Confirm detection works
- [x] Confirm finding gets written to DynamoDB
- [x] Delete RDS test databases after testing 
- 
- 

## Phase 8 --- CS50P requirements

-   [x] Have `main()` in `project.py`
-   [x] Have at least 3 additional functions
-   [ ] Create `test_project.py`
-   [ ] Write pytest tests for at least 3 functions
-   [ ] Finish `requirements.txt`
-   [ ] Write the required `README.md`
-   [ ] Record the CS50P project demonstration video
-   [ ] Submit to CS50P

## Phase 9 --- Portfolio polish

-   [ ] Clean up GitHub repository
-   [ ] Write a strong README explaining **what problem the project
    solves**
-   [ ] Add an architecture diagram
-   [ ] Include example findings/output
-   [ ] Explain the security decisions you made
-   [ ] Make sure **NO AWS keys or secrets are in Git history**
-   [ ] Put the finished project on your resume/portfolio
