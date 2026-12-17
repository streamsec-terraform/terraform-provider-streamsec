## 1.17.0 (Unreleased)

FEATURES:

* **New Resource:** `streamsec_azure_connection`: connects an Azure tenant, its management groups or some of its subscriptions, and reads the events token for a collector.
* **New Resource:** `streamsec_azure_connection_ack`: finishes the connection once its install in Azure exists (sign-in, logs, install check, subscriptions), continuing an apply that stopped midway.

## 1.16.0

FEATURES:

* New resources `streamsec_aws_organization`, `streamsec_aws_organization_connect` and `streamsec_aws_organization_install_ack` connect an AWS organization through StackSets.
* New resources `streamsec_aws_log_source` and `streamsec_aws_log_source_install_ack` connect an AWS log source (an S3 bucket or EKS audit logs) through a CloudFormation stack.

ENHANCEMENTS:

* data-source/streamsec_aws_account: new `wait_minutes` to wait for an account that an organization onboarding is still adding.

BUG FIXES:

* data-source/streamsec_aws_account: no crash on null fields (for example an account added through an organization), and a clear error when the account is not found.

## 0.1.0 (Unreleased)

FEATURES:
