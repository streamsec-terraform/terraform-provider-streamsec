# Finishes the connection once its install in Azure exists: the same logs settings
# as on the connection, and the subscriptions Stream Security doesn't scan.
resource "streamsec_azure_connection_ack" "main" {
  connection_id = streamsec_azure_connection.main.id

  realtime = streamsec_azure_connection.main.realtime
  entra    = streamsec_azure_connection.main.entra

  excluded_subscription_ids = ["00000000-0000-0000-0000-000000000003"]
  auto_onboard              = true

  timeouts {
    create = "45m"
  }
}

# A management-groups connection that signs in with your own app registration.
resource "streamsec_azure_connection_ack" "platform" {
  connection_id = streamsec_azure_connection.platform.id

  own_app_client_id     = "00000000-0000-0000-0000-00000000000b"
  own_app_client_secret = var.streamsec_app_secret

  realtime          = "stream"
  management_groups = ["platform", "landing-zones"]
}
