# The module "organization" of terraform-streamsec-aws-account is the normal way to use this.
resource "streamsec_aws_organization" "main" {
  display_name          = "my-org"
  management_account_id = "111122223333"
  stack_region          = "us-east-1"
}
