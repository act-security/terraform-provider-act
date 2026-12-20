package client

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"

	"github.com/act-security/terraform-provider-act/internal/apigen"
)

func (c *Client) GetGcpOnboarding(ctx context.Context, params apigen.GetGcpOnboardingParams) (*apigen.GcpOnboarding, error) {
	resp, err := c.api.GetGcpOnboardingWithResponse(ctx, &params)
	if err != nil {
		return nil, err
	}
	if resp.JSON200 == nil {
		return nil, newAPIError(resp.StatusCode(), resp.Body)
	}
	return resp.JSON200, nil
}

func (c *Client) GetGcpDeployment(ctx context.Context, id string) (*GcpDeploymentResult, error) {
	resp, err := c.api.GetGcpDeploymentWithResponse(ctx, id)
	if err != nil {
		return nil, err
	}
	if resp.StatusCode() == http.StatusNotFound {
		return nil, nil
	}
	return deploymentResult(resp.JSON200, resp.HTTPResponse, resp.Body)
}

func (c *Client) CreateGcpDeployment(ctx context.Context, req DeploymentCreateRequest[apigen.GcpDeploymentCreate]) (*GcpDeploymentResult, error) {
	resp, err := c.api.CreateGcpDeploymentWithResponse(ctx, &apigen.CreateGcpDeploymentParams{IdempotencyKey: req.IdempotencyKey}, req.Body)
	if err != nil {
		return nil, err
	}
	return deploymentResult(resp.JSON201, resp.HTTPResponse, resp.Body)
}

func (c *Client) UpdateGcpDeployment(ctx context.Context, req DeploymentUpdateRequest) (*GcpDeploymentResult, error) {
	body, err := json.Marshal(req.Patch)
	if err != nil {
		return nil, err
	}
	resp, err := c.api.UpdateGcpDeploymentWithBodyWithResponse(ctx, req.ID, &apigen.UpdateGcpDeploymentParams{IfMatch: req.ETag}, "application/json", bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	return deploymentResult(resp.JSON200, resp.HTTPResponse, resp.Body)
}

func (c *Client) VerifyGcpDeployment(ctx context.Context, ref DeploymentRef) (*GcpDeploymentResult, error) {
	resp, err := c.api.VerifyGcpDeploymentWithResponse(ctx, ref.ID, &apigen.VerifyGcpDeploymentParams{IfMatch: ref.ETag})
	if err != nil {
		return nil, err
	}
	return deploymentResult(resp.JSON200, resp.HTTPResponse, resp.Body)
}

func (c *Client) DeleteGcpDeployment(ctx context.Context, ref DeploymentRef) ([]apigen.CleanupItem, error) {
	params := &apigen.DeleteGcpDeploymentParams{}
	if ref.ETag != "" {
		params.IfMatch = &ref.ETag
	}
	resp, err := c.api.DeleteGcpDeploymentWithResponse(ctx, ref.ID, params)
	if err != nil {
		return nil, err
	}
	switch {
	case resp.JSON200 != nil:
		return resp.JSON200.CleanupRequired, nil
	case resp.StatusCode() == http.StatusNoContent, resp.StatusCode() == http.StatusNotFound:
		return nil, nil
	default:
		return nil, newAPIError(resp.StatusCode(), resp.Body)
	}
}
