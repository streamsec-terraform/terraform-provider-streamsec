// Copyright (c) HashiCorp, Inc.
// SPDX-License-Identifier: MPL-2.0

package provider

import (
	"context"
	"fmt"
	"terraform-provider-streamsec/internal/client"
	"terraform-provider-streamsec/internal/utils"
	"time"

	"github.com/hashicorp/terraform-plugin-framework/datasource"
	"github.com/hashicorp/terraform-plugin-framework/datasource/schema"
	"github.com/hashicorp/terraform-plugin-framework/types"
	"github.com/hashicorp/terraform-plugin-log/tflog"
)

// Ensure provider defined types fully satisfy framework interfaces.
var _ datasource.DataSource = &AWSAccountDataSource{}

func NewAWSAccountDataSource() datasource.DataSource {
	return &AWSAccountDataSource{}
}

// AWSAccountDataSource defines the data source implementation.
type AWSAccountDataSource struct {
	client *client.Client
}

// AWSAccountDataSourceModel describes the data source data model.
type AWSAccountDataSourceModel struct {
	ID                       types.String `tfsdk:"id"`
	CloudAccountID           types.String `tfsdk:"cloud_account_id"`
	DisplayName              types.String `tfsdk:"display_name"`
	CloudRegions             types.List   `tfsdk:"cloud_regions"`
	TemplateURL              types.String `tfsdk:"template_url"`
	ExternalID               types.String `tfsdk:"external_id"`
	StreamSecCollectionToken types.String `tfsdk:"streamsec_collection_token"`
	AccountAuthToken         types.String `tfsdk:"account_auth_token"`
	WaitMinutes              types.Int64  `tfsdk:"wait_minutes"`
}

// accountWaitInterval is how often a missing account is looked up again while wait_minutes runs.
var accountWaitInterval = 15 * time.Second

// accountWaitUnit is the unit of wait_minutes (shorter in tests).
var accountWaitUnit = time.Minute

func (d *AWSAccountDataSource) Metadata(ctx context.Context, req datasource.MetadataRequest, resp *datasource.MetadataResponse) {
	resp.TypeName = req.ProviderTypeName + "_aws_account"
}

func (d *AWSAccountDataSource) Schema(ctx context.Context, req datasource.SchemaRequest, resp *datasource.SchemaResponse) {
	resp.Schema = schema.Schema{
		// This description is used by the documentation generator and the language server.
		MarkdownDescription: "AWSAccount data source",

		Attributes: map[string]schema.Attribute{
			"cloud_account_id": schema.StringAttribute{
				MarkdownDescription: "aws account id",
				Required:            true,
			},
			"wait_minutes": schema.Int64Attribute{
				MarkdownDescription: "Minutes to wait for the account to appear in Stream, for example while an organization onboarding adds its accounts. Default 0.",
				Optional:            true,
			},
			"id": schema.StringAttribute{
				MarkdownDescription: "The internal ID of the account.",
				Computed:            true,
			},
			"display_name": schema.StringAttribute{
				MarkdownDescription: "The display name of the account.",
				Computed:            true,
			},
			"cloud_regions": schema.ListAttribute{
				MarkdownDescription: "The cloud regions of the account.",
				Computed:            true,
				ElementType:         types.StringType,
			},
			"template_url": schema.StringAttribute{
				MarkdownDescription: "The template URL of the account.",
				Computed:            true,
			},
			"external_id": schema.StringAttribute{
				MarkdownDescription: "The external ID of the account.",
				Computed:            true,
			},
			"streamsec_collection_token": schema.StringAttribute{
				MarkdownDescription: "The Stream Security collection token of the account.",
				Computed:            true,
			},
			"account_auth_token": schema.StringAttribute{
				MarkdownDescription: "The account auth token of the account.",
				Computed:            true,
			},
		},
	}
}

func (d *AWSAccountDataSource) Configure(ctx context.Context, req datasource.ConfigureRequest, resp *datasource.ConfigureResponse) {
	// Prevent panic if the provider has not been configured.
	if req.ProviderData == nil {
		return
	}

	client, ok := req.ProviderData.(*client.Client)

	if !ok {
		resp.Diagnostics.AddError(
			"Unexpected Data Source Configure Type",
			fmt.Sprintf("Expected *http.Client, got: %T. Please report this issue to the provider developers.", req.ProviderData),
		)

		return
	}

	d.client = client
}

func (d *AWSAccountDataSource) Read(ctx context.Context, req datasource.ReadRequest, resp *datasource.ReadResponse) {
	var data AWSAccountDataSourceModel

	// Read Terraform configuration data into the model
	resp.Diagnostics.Append(req.Config.Get(ctx, &data)...)

	if resp.Diagnostics.HasError() {
		return
	}

	query := `
		query {
			accounts {
				_id
				account_type
				cloud_account_id
				display_name
				cloud_regions
				template_url
				external_id
				lightlytics_collection_token
				account_auth_token
				status
			}
		}`

	deadline := time.Now().Add(time.Duration(data.WaitMinutes.ValueInt64()) * accountWaitUnit)
	// With wait_minutes, no lookup runs past the deadline. Without it, one lookup with the caller's context.
	lookupCtx := ctx
	if data.WaitMinutes.ValueInt64() > 0 {
		var cancel context.CancelFunc
		lookupCtx, cancel = context.WithDeadline(ctx, deadline)
		defer cancel()
	}
	accountFound := false
	for {
		res, err := d.client.DoRequestContext(lookupCtx, query, nil)

		if err != nil && ctx.Err() == nil && lookupCtx.Err() != nil {
			break // the wait ended during a lookup: the last answer stands
		}
		if err != nil {
			resp.Diagnostics.AddError("Client Error", fmt.Sprintf("Unable to get account, got error: %s", err))
			return
		}

		accounts, _ := res["accounts"].([]interface{})
		accountFound = false // each answer on its own: an account removed during the wait is not found

		for _, acc := range accounts {
			account, _ := acc.(map[string]interface{})
			if cloudID, _ := account["cloud_account_id"].(string); cloudID != data.CloudAccountID.ValueString() {
				continue
			}
			if status, _ := account["status"].(string); status == "DELETING" {
				resp.Diagnostics.AddError("Resource status is DELETING", fmt.Sprintf("Stream is removing AWS account %s, for example because an organization no longer scans it (included_account_ids, excluded_account_ids, exclude_account_tags). Log sources of this account need it scanned.", data.CloudAccountID.ValueString()))
				return
			}
			// Fields can be null, for example template_url on an account added through an organization.
			data.ID = accountString(account["_id"])
			data.DisplayName = accountString(account["display_name"])
			regions, _ := account["cloud_regions"].([]interface{})
			data.CloudRegions = utils.ConvertInterfaceToTypesList(regions)
			data.TemplateURL = accountString(account["template_url"])
			data.ExternalID = accountString(account["external_id"])
			data.StreamSecCollectionToken = accountString(account["lightlytics_collection_token"])
			data.AccountAuthToken = accountString(account["account_auth_token"])
			accountFound = true
		}
		// With wait_minutes, also wait for the collection token: an account an organization just added gets it
		// a little later, and a log source of the account needs it.
		ready := accountFound && (data.WaitMinutes.ValueInt64() <= 0 || data.StreamSecCollectionToken.ValueString() != "")
		if ready || !time.Now().Before(deadline) {
			break
		}
		select {
		case <-ctx.Done():
			resp.Diagnostics.AddError("AWS account not found", "Stopped while waiting for the account.")
			return
		case <-lookupCtx.Done():
		case <-time.After(accountWaitInterval):
		}
	}

	if !accountFound {
		resp.Diagnostics.AddError("AWS account not found",
			fmt.Sprintf("AWS account %s is not in this Stream Security workspace. Connect it first; in the same root, set wait_for on the module.", data.CloudAccountID.ValueString()))
		return
	}

	resp.Diagnostics.Append(resp.State.Set(ctx, &data)...)

	// Write logs using the tflog package
	// Documentation: https://terraform.io/plugin/log
	tflog.Trace(ctx, "read a data source")

	// Save data into Terraform state
	resp.Diagnostics.Append(resp.State.Set(ctx, &data)...)
}

// accountString is the string value, or null when the API gives null.
func accountString(v interface{}) types.String {
	if s, ok := v.(string); ok {
		return types.StringValue(s)
	}
	return types.StringNull()
}
