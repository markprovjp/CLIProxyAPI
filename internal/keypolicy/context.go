package keypolicy

import (
	"context"
	"strings"

	"github.com/gin-gonic/gin"
	"github.com/tidwall/gjson"
)

type imagePreflightCountContextKey struct{}
type suppressImplicitImageGenerationContextKey struct{}

// WithImagePreflightCount marks how many image attempts were reserved before upstream execution.
func WithImagePreflightCount(ctx context.Context, count int64) context.Context {
	if ctx == nil {
		ctx = context.Background()
	}
	if count < 0 {
		count = 0
	}
	return context.WithValue(ctx, imagePreflightCountContextKey{}, count)
}

// ImagePreflightCountFromContext returns the preflighted image-attempt count for this request.
func ImagePreflightCountFromContext(ctx context.Context) int64 {
	if ctx == nil {
		return 0
	}
	if count, ok := ctx.Value(imagePreflightCountContextKey{}).(int64); ok && count > 0 {
		return count
	}
	ginCtx, ok := ctx.Value("gin").(*gin.Context)
	if !ok || ginCtx == nil {
		return 0
	}
	if value, ok := ginCtx.Get("keypolicyImagePreflightCount"); ok {
		if count, ok := value.(int64); ok && count > 0 {
			return count
		}
	}
	return 0
}

// WithSuppressImplicitImageGeneration disables automatic image_generation tool injection.
func WithSuppressImplicitImageGeneration(ctx context.Context, suppress bool) context.Context {
	if ctx == nil {
		ctx = context.Background()
	}
	return context.WithValue(ctx, suppressImplicitImageGenerationContextKey{}, suppress)
}

// SuppressImplicitImageGenerationFromContext reports whether implicit image_generation injection is disabled.
func SuppressImplicitImageGenerationFromContext(ctx context.Context) bool {
	if ctx == nil {
		return false
	}
	if suppress, ok := ctx.Value(suppressImplicitImageGenerationContextKey{}).(bool); ok {
		return suppress
	}
	ginCtx, ok := ctx.Value("gin").(*gin.Context)
	if !ok || ginCtx == nil {
		return false
	}
	if value, ok := ginCtx.Get("keypolicySuppressImplicitImageGeneration"); ok {
		suppress, _ := value.(bool)
		return suppress
	}
	return false
}

// ExplicitImageGenerationRequested reports whether a request explicitly exposes or forces
// the Responses API image_generation tool. It deliberately ignores natural-language
// prompts; only structured tool fields count.
func ExplicitImageGenerationRequested(payload []byte) bool {
	if len(payload) == 0 {
		return false
	}
	root := gjson.ParseBytes(payload)
	return imageGenerationToolsRequested(root.Get("tools")) ||
		imageGenerationToolsRequested(root.Get("request.tools")) ||
		imageGenerationToolChoiceRequested(root.Get("tool_choice")) ||
		imageGenerationToolChoiceRequested(root.Get("request.tool_choice"))
}

func imageGenerationToolsRequested(tools gjson.Result) bool {
	if !tools.IsArray() {
		return false
	}
	for _, tool := range tools.Array() {
		if imageGenerationToolRequested(tool) {
			return true
		}
	}
	return false
}

func imageGenerationToolChoiceRequested(choice gjson.Result) bool {
	if !choice.Exists() {
		return false
	}
	if choice.Type == gjson.String {
		return strings.EqualFold(strings.TrimSpace(choice.String()), "image_generation")
	}
	if !choice.IsObject() {
		return false
	}
	if imageGenerationToolRequested(choice) {
		return true
	}
	if strings.EqualFold(strings.TrimSpace(choice.Get("type").String()), "allowed_tools") {
		return imageGenerationToolsRequested(choice.Get("tools"))
	}
	name := strings.TrimSpace(choice.Get("name").String())
	return name == "image_generation" || name == "image_gen.imagegen"
}

func imageGenerationToolRequested(tool gjson.Result) bool {
	switch strings.ToLower(strings.TrimSpace(tool.Get("type").String())) {
	case "image_generation":
		return true
	case "function":
		return strings.TrimSpace(tool.Get("name").String()) == "image_gen.imagegen"
	case "namespace":
		if strings.TrimSpace(tool.Get("name").String()) != "image_gen" {
			return false
		}
		nested := tool.Get("tools")
		if !nested.IsArray() {
			return false
		}
		for _, nestedTool := range nested.Array() {
			if strings.ToLower(strings.TrimSpace(nestedTool.Get("type").String())) == "function" && strings.TrimSpace(nestedTool.Get("name").String()) == "imagegen" {
				return true
			}
		}
	}
	return false
}
