# An Azure connection is imported by its Stream Security id. Set tenant_id to the tenant's GUID, lowercase:
# an imported connection reads the tenant back as its lowercase GUID, and a primary domain there replaces the connection.
terraform import streamsec_azure_connection.main 6750a1b2c3d4e5f6a7b8c9d0
