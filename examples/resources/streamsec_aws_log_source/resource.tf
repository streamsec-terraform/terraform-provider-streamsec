resource "streamsec_aws_log_source" "bucket" {
  kind       = "bucket"
  account_id = streamsec_aws_account.main.id
  bucket     = "example-logs"
  region     = "us-east-1"
}

# Deploy the stack with the name, region and template of the log source.
# The resource-level `region` needs AWS provider v6 or later.
resource "aws_cloudformation_stack" "log_source" {
  name         = streamsec_aws_log_source.bucket.stack_name
  region       = streamsec_aws_log_source.bucket.stack_region
  template_url = streamsec_aws_log_source.bucket.template_url
  parameters   = streamsec_aws_log_source.bucket.parameters
  capabilities = ["CAPABILITY_NAMED_IAM", "CAPABILITY_IAM"]
}
