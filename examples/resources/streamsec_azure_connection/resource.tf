# Connects the whole tenant, with real-time events through the Event Hub the install
# creates and the Entra ID audit and sign-in logs. The install in Azure carries
# short_id and connection_token; collector_token is for the events collector.
resource "streamsec_azure_connection" "main" {
  display_name = "Main tenant"
  tenant_id    = "00000000-0000-0000-0000-000000000000"
  scope        = "tenant"

  realtime = "stream"
  entra = {
    categories = ["AuditLogs", "SignInLogs"]
  }

  collector = true
}

# Connects two subscriptions, with real-time events from your own Event Hub.
resource "streamsec_azure_connection" "payments" {
  display_name     = "Payments"
  tenant_id        = "00000000-0000-0000-0000-000000000000"
  scope            = "subscriptions"
  subscription_ids = ["00000000-0000-0000-0000-000000000001", "00000000-0000-0000-0000-000000000002"]

  realtime = "own"
  own_hub = {
    namespace = "payments-events"
    name      = "activity"
  }
}

# Connects the management groups its install is deployed to, which the ack lists,
# with real-time events through the Event Hub the install creates.
resource "streamsec_azure_connection" "platform" {
  display_name = "Platform"
  tenant_id    = "00000000-0000-0000-0000-000000000000"
  scope        = "management_groups"

  realtime = "stream"
}
