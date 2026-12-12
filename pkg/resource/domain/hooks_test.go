// Copyright Amazon.com Inc. or its affiliates. All Rights Reserved.
//
// Licensed under the Apache License, Version 2.0 (the "License"). You may
// not use this file except in compliance with the License. A copy of the
// License is located at
//
//     http://aws.amazon.com/apache2.0/
//
// or in the "license" file accompanying this file. This file is distributed
// on an "AS IS" BASIS, WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either
// express or implied. See the License for the specific language governing
// permissions and limitations under the License.

package domain

import (
	"errors"
	"fmt"
	"testing"
	"time"

	svcsdktypes "github.com/aws/aws-sdk-go-v2/service/opensearch/types"
	"github.com/aws/smithy-go"
)

func TestIsChangeAlreadyInProgress(t *testing.T) {
	tests := []struct {
		name string
		err  error
		want bool
	}{
		{
			name: "nil error",
			err:  nil,
			want: false,
		},
		{
			name: "non-API error",
			err:  errors.New("connection reset"),
			want: false,
		},
		{
			name: "change in progress is transient",
			err: &svcsdktypes.ValidationException{
				Message: awsString("A change/update is in progress. Please wait for it to complete before requesting another change."),
			},
			want: true,
		},
		{
			name: "wrapped change in progress is transient",
			err: fmt.Errorf("operation error OpenSearch: UpdateDomainConfig: %w",
				&svcsdktypes.ValidationException{
					Message: awsString("A change/update is in progress. Please wait for it to complete before requesting another change."),
				}),
			want: true,
		},
		{
			name: "invalid spec stays terminal",
			err: &svcsdktypes.ValidationException{
				Message: awsString("You must choose an even number of data nodes for a two Availability Zone deployment"),
			},
			want: false,
		},
		{
			name: "other API error code is not matched",
			err: &smithy.GenericAPIError{
				Code:    "ResourceNotFoundException",
				Message: "A change/update is in progress",
			},
			want: false,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := isChangeAlreadyInProgress(tt.err); got != tt.want {
				t.Errorf("isChangeAlreadyInProgress() = %v, want %v", got, tt.want)
			}
		})
	}
}

func awsString(s string) *string { return &s }

func TestIsServiceLinkedRoleMissing(t *testing.T) {
	const slrMessage = "Before you can proceed, you must enable a service-linked role to give Amazon OpenSearch Service permissions to access your VPC."
	tests := []struct {
		name string
		err  error
		want bool
	}{
		{
			name: "nil error",
			err:  nil,
			want: false,
		},
		{
			name: "missing service-linked role is transient",
			err:  &svcsdktypes.ValidationException{Message: awsString(slrMessage)},
			want: true,
		},
		{
			name: "wrapped missing service-linked role is transient",
			err: fmt.Errorf("operation error OpenSearch: CreateDomain: %w",
				&svcsdktypes.ValidationException{Message: awsString(slrMessage)}),
			want: true,
		},
		{
			name: "invalid spec stays terminal",
			err: &svcsdktypes.ValidationException{
				Message: awsString("You must choose an even number of data nodes for a two Availability Zone deployment"),
			},
			want: false,
		},
		{
			name: "other API error code is not matched",
			err: &smithy.GenericAPIError{
				Code:    "AccessDeniedException",
				Message: slrMessage,
			},
			want: false,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := isServiceLinkedRoleMissing(tt.err); got != tt.want {
				t.Errorf("isServiceLinkedRoleMissing() = %v, want %v", got, tt.want)
			}
		})
	}
}

func TestRequeueWaitServiceLinkedRole(t *testing.T) {
	tests := []struct {
		name string
		age  time.Duration
		want time.Duration
	}{
		{name: "new resource starts at the minimum", age: 0, want: 30 * time.Second},
		{name: "young resource is raised to the minimum", age: 10 * time.Second, want: 30 * time.Second},
		{name: "delay grows with resource age", age: 4 * time.Minute, want: 4 * time.Minute},
		{name: "old resource is capped", age: 3 * time.Hour, want: 15 * time.Minute},
	}
	rm := &resourceManager{}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := serviceLinkedRoleRequeueDelay(tt.age); got != tt.want {
				t.Errorf("serviceLinkedRoleRequeueDelay(%v) = %v, want %v", tt.age, got, tt.want)
			}
			err := requeueWaitServiceLinkedRole(time.Now().Add(-tt.age))
			if got := err.Duration(); got < tt.want || got > tt.want+time.Second {
				t.Errorf("requeueWaitServiceLinkedRole().Duration() = %v, want %v", got, tt.want)
			}
			wantMsg := fmt.Sprintf("CreateDomain needs the AWSServiceRoleForAmazonOpenSearchService service-linked role; retrying in %s. Create it or grant the controller's role iam:CreateServiceLinkedRole", err.Duration())
			if got := err.Unwrap().Error(); got != wantMsg {
				t.Errorf("requeueWaitServiceLinkedRole() message = %q, want %q", got, wantMsg)
			}
			if rm.terminalAWSError(err) {
				t.Error("requeueWaitServiceLinkedRole is classified as a terminal AWS error")
			}
		})
	}
}
