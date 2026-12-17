# Create this after the install stack of the organization.
resource "streamsec_aws_organization_install_ack" "main" {
  organization_id         = streamsec_aws_organization.main.id
  install_stack_id        = "arn:aws:cloudformation:us-east-1:111122223333:stack/StreamSecurity-abc123-Install/example"
  install_parameters_hash = "example-hash"

  depends_on = [streamsec_aws_organization_connect.main]
}
