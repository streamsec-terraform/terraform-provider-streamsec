# A finished Azure connection's acknowledgement is imported by the connection's Stream Security id.
# Its own app's secret can't be read back: the first apply after the import saves it again.
terraform import streamsec_azure_connection_ack.main 6750a1b2c3d4e5f6a7b8c9d0
