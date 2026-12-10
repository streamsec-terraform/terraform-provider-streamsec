# Create this after the access stack of the organization.
resource "streamsec_aws_organization_connect" "main" {
  organization_id         = streamsec_aws_organization.main.id
  organizational_unit_ids = ["r-ab12"]
  realtime_regions        = ["us-east-1"]

  depends_on = [aws_cloudformation_stack.access]
}
