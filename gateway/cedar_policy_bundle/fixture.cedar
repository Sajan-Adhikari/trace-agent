// cMCP checks each call twice (request: context.arguments; response: context.egress); action = tool name in CamelCase.
// Paths are matched exactly, never with `like`: Cedar cannot canonicalise, so "input*" would match "input/../../etc".

@id("read-input")
permit (principal, action == Action::"ReadFile", resource)
when {
  context.workflow_id == "gateway-fixture" &&
  context has arguments && context.arguments has path &&
  context.arguments.path == "input.txt"
};

@id("write-result")
permit (principal, action == Action::"WriteFile", resource)
when {
  context.workflow_id == "gateway-fixture" &&
  context has arguments && context.arguments has path &&
  context.arguments.path == "result.txt"
};

// Responses: without this permit cMCP would run an allowed call, then refuse its response
// and log it only as egress_denied.
@id("responses-for-gateway-fixture")
permit (principal, action, resource)
when { context has egress && context.egress && context.workflow_id == "gateway-fixture" };

// Cedar cannot see leases: the tool server asks the RAE on every publish_result call.
@id("publish-result")
permit (principal, action == Action::"PublishResult", resource)
when {
  context.workflow_id == "gateway-publish" &&
  context has arguments && context.arguments has path &&
  context.arguments.path == "result.txt"
};

@id("responses-for-gateway-publish")
permit (principal, action, resource)
when { context has egress && context.egress && context.workflow_id == "gateway-publish" };
