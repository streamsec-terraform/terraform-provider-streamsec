# Create this after the access StackSet of the organization.
resource "streamsec_aws_organization_connect" "main" {
  organization_id         = streamsec_aws_organization.main.id
  organizational_unit_ids = ["r-ab12"]
  realtime_regions        = ["us-east-1"]
}
