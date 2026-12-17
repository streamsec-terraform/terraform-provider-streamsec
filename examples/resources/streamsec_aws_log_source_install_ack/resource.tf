# Create this after the stack of the log source.
resource "streamsec_aws_log_source_install_ack" "bucket" {
  log_source_id = streamsec_aws_log_source.bucket.id

  depends_on = [aws_cloudformation_stack.log_source]
}
