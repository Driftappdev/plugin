// Package examples demonstrates how to wire all 7 enterprise toolkit modules
// together into a single microservice — copy and adapt for your own services.
package main

import (
	"context"
	"fmt"
	"log"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/driftappdev/plugin/common"
	"github.com/driftappdev/plugin/distlock"
	"github.com/driftappdev/plugin/featureflag"
	"github.com/driftappdev/plugin/plugin"
	"github.com/driftappdev/plugin/policy"
	"github.com/driftappdev/plugin/ratelimit"
	"github.com/driftappdev/plugin/servicemesh"
	"github.com/driftappdev/plugin/workflow"
	"github.com/go-redis/redis/v8"
)

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	// ── 1. Logger ──────────────────────────────────────────────────────────
	logger := common.MustNewLogger("info", common.WithConsoleEncoding())
	logger.Info("🚀 enterprise-toolkit: starting")

	// ── Redis client (shared across all modules) ───────────────────────────
	redisClient := redis.NewClient(&redis.Options{
		Addr:         getEnv("REDIS_ADDR", "localhost:6379"),
		Password:     getEnv("REDIS_PASSWORD", ""),
		DB:           0,
		DialTimeout:  5 * time.Second,
		ReadTimeout:  3 * time.Second,
		WriteTimeout: 3 * time.Second,
		PoolSize:     20,
	})

	if err := redisClient.Ping(ctx).Err(); err != nil {
		logger.Warn("redis unavailable — some modules will use in-memory fallback",
			common.Error(err))
	}

	// ── Health registry ────────────────────────────────────────────────────
	healthRegistry := common.NewHealthRegistry()

	// ══════════════════════════════════════════════════════════════════════
	// MODULE 1: FEATURE FLAGS
	// ══════════════════════════════════════════════════════════════════════
	ffBackend := featureflag.NewRedisBackend(redisClient, logger)
	ffManager, err := featureflag.NewManager(featureflag.ManagerConfig{
		Backend:  ffBackend,
		Logger:   logger,
		CacheTTL: 30 * time.Second,
	})
	if err != nil {
		log.Fatalf("feature flag manager: %v", err)
	}
	if err := ffManager.Start(ctx); err != nil {
		logger.Warn("feature flag watch failed", common.Error(err))
	}

	// Seed some example flags
	seedFeatureFlags(ctx, ffManager, logger)

	// Example evaluation
	ectx := &featureflag.EvaluationContext{
		UserID:   "user-123",
		TenantID: "tenant-abc",
		Attributes: map[string]any{
			"plan":    "enterprise",
			"country": "TH",
			"beta":    true,
		},
	}
	if ffManager.IsEnabled(ctx, "new-checkout-flow", ectx) {
		logger.Info("✅ feature flag: new-checkout-flow is ON for this user")
	}
	maxItems := ffManager.Int(ctx, "max-cart-items", ectx, 50)
	logger.Info("feature flag: max-cart-items", common.Int("value", maxItems))

	// ══════════════════════════════════════════════════════════════════════
	// MODULE 2: PLUGIN SYSTEM
	// ══════════════════════════════════════════════════════════════════════
	pluginRegistry := plugin.NewRegistry(plugin.RegistryConfig{
		HostVersion: plugin.Version{Major: 1, Minor: 2, Patch: 0},
		Logger:      logger,
	})

	// Register a built-in example plugin
	examplePlugin := plugin.NewBasePlugin("example-auth", "1.0.0",
		plugin.CapabilityAuthProvider, plugin.CapabilityEventHandler)
	// In production: pluginRegistry.LoadFromDirectory(ctx, "./plugins")
	// For demo, we just log
	_ = examplePlugin
	logger.Info("plugin registry initialized",
		common.Int("plugins", len(pluginRegistry.List())))

	// Subscribe to plugin events
	pluginRegistry.Subscribe("user.login", func(ctx context.Context, e plugin.Event) error {
		logger.Info("plugin event received",
			common.String("type", e.Type),
			common.String("source", e.Source))
		return nil
	})

	// ══════════════════════════════════════════════════════════════════════
	// MODULE 3: DISTRIBUTED LOCK
	// ══════════════════════════════════════════════════════════════════════
	locker := distlock.NewRedisLocker(distlock.RedisLockerConfig{
		Client:    redisClient,
		Logger:    logger,
		OwnerName: "payment-service",
	})

	// Example: process a payment with a distributed lock
	go func() {
		orderID := "order-789"
		err := distlock.WithLock(ctx, locker, "payment:"+orderID,
			func(ctx context.Context, token int64) error {
				logger.Info("🔒 distlock: processing payment",
					common.String("order_id", orderID),
					common.Int64("fencing_token", token))
				time.Sleep(100 * time.Millisecond) // simulate work
				logger.Info("💳 distlock: payment processed", common.String("order_id", orderID))
				return nil
			},
			distlock.WithTTL(30*time.Second),
			distlock.WithOwnerName("payment-service"),
		)
		if err != nil {
			logger.Error("payment lock failed", common.Error(err))
		}
	}()

	// ══════════════════════════════════════════════════════════════════════
	// MODULE 4: SERVICE MESH
	// ══════════════════════════════════════════════════════════════════════
	discovery := servicemesh.NewStaticDiscovery(map[string][]*servicemesh.Endpoint{
		"inventory-service": {
			{ID: "inv-1", Address: "inventory-1.internal:8080", Weight: 2, Healthy: true},
			{ID: "inv-2", Address: "inventory-2.internal:8080", Weight: 1, Healthy: true},
		},
		"notification-service": {
			{ID: "notif-1", Address: "notification.internal:8080", Weight: 1, Healthy: true},
		},
	})

	mesh := servicemesh.NewMesh(servicemesh.MeshConfig{
		Discovery: discovery,
		Logger:    logger,
	})

	mesh.RegisterService(servicemesh.ServiceClientConfig{
		ServiceName: "inventory-service",
		LBStrategy:  servicemesh.LBWeighted,
		Timeout:     10 * time.Second,
		MaxRetries:  3,
	})
	mesh.RegisterService(servicemesh.ServiceClientConfig{
		ServiceName: "notification-service",
		LBStrategy:  servicemesh.LBRoundRobin,
		Timeout:     5 * time.Second,
		MaxRetries:  2,
	})
	logger.Info("service mesh initialized")

	// ══════════════════════════════════════════════════════════════════════
	// MODULE 5: POLICY ENGINE (RBAC + ABAC)
	// ══════════════════════════════════════════════════════════════════════
	policyStore := policy.NewMemoryPolicyStore()
	policyEngine := policy.NewEngine(policy.EngineConfig{
		Store:  policyStore,
		Logger: logger,
		Audit:  policy.NewLoggerAuditLog(logger),
	})

	setupPolicies(ctx, policyStore, logger)

	// Example authorization check
	authReq := policy.Request{
		Subject: policy.Subject{
			ID:    "user-123",
			Type:  "user",
			Roles: []string{"editor"},
			Attributes: map[string]any{
				"department": "engineering",
			},
		},
		Action:   policy.ActionWrite,
		Resource: policy.Resource{Type: "document", ID: "doc-456", Owner: "user-123"},
		TenantID: "tenant-abc",
	}

	decision, _ := policyEngine.Authorize(ctx, authReq)
	logger.Info("policy decision",
		common.String("effect", string(decision.Effect)),
		common.String("reason", decision.Reason))

	// ══════════════════════════════════════════════════════════════════════
	// MODULE 6: DISTRIBUTED RATE LIMITER
	// ══════════════════════════════════════════════════════════════════════
	rl := ratelimit.NewRedisLimiter(ratelimit.RedisLimiterConfig{
		Client:  redisClient,
		Logger:  logger,
	})

	quotaMgr := ratelimit.NewQuotaManager(redisClient, logger)

	// Test rate limiting
	for i := 0; i < 5; i++ {
		result, _ := rl.Allow(ctx, ratelimit.LimitConfig{
			Key:       "api:user-123",
			Limit:     3,
			Window:    time.Minute,
			Algorithm: ratelimit.AlgorithmSlidingWindow,
		})
		logger.Info("rate limit check",
			common.Int("attempt", i+1),
			common.Bool("allowed", result.Allowed),
			common.Int64("remaining", result.Remaining))
	}

	// Monthly quota check
	quota, _ := quotaMgr.Consume(ctx, "user-123", ratelimit.QuotaPeriodMonthly, 10000, 1)
	logger.Info("quota check",
		common.Int64("used", quota.Used),
		common.Int64("limit", quota.Limit))

	// ══════════════════════════════════════════════════════════════════════
	// MODULE 7: WORKFLOW ENGINE (Saga)
	// ══════════════════════════════════════════════════════════════════════
	wfStore := workflow.NewRedisWorkflowStore(redisClient, 24*time.Hour)
	wfEngine := workflow.NewEngine(workflow.EngineConfig{
		Store:  wfStore,
		Logger: logger,
		Hooks: []workflow.Hook{
			{
				OnComplete: func(ctx context.Context, inst *workflow.WorkflowInstance) {
					logger.Info("workflow completed hook", common.String("id", inst.ID))
				},
				OnFail: func(ctx context.Context, inst *workflow.WorkflowInstance, err error) {
					logger.Error("workflow failed hook",
						common.String("id", inst.ID), common.Error(err))
				},
			},
		},
	})

	// Define order-processing workflow (Saga pattern)
	orderWf := buildOrderWorkflow()
	if err := wfEngine.Register(orderWf); err != nil {
		log.Fatalf("register workflow: %v", err)
	}

	// Start a workflow instance
	instance, err := wfEngine.Start(ctx, "order-processing", workflow.StartOptions{
		Input: map[string]any{
			"order_id":   "order-001",
			"customer":   "Alice",
			"amount":     2999,
			"currency":   "THB",
		},
		TenantID: "tenant-abc",
	})
	if err != nil {
		logger.Error("start workflow failed", common.Error(err))
	} else {
		logger.Info("workflow started", common.String("id", instance.ID))
	}

	// ══════════════════════════════════════════════════════════════════════
	// HTTP SERVER: health + API endpoints
	// ══════════════════════════════════════════════════════════════════════

	// Register health checkers
	healthRegistry.Register("redis", &redisHealthChecker{client: redisClient})
	healthRegistry.Register("mesh", &meshHealthChecker{mesh: mesh})

	mux := http.NewServeMux()

	// Health endpoints
	mux.Handle("/health", healthRegistry.HTTPHandler())
	mux.Handle("/readiness", healthRegistry.HTTPHandler())
	mux.Handle("/liveness", healthRegistry.HTTPHandler())

	// Example API with rate limiting + policy middleware
	apiHandler := buildAPIHandler(ffManager, policyEngine, rl, mesh, locker, logger)

	// Apply rate limiting middleware to API routes
	rateLimitMiddleware := ratelimit.HTTPMiddleware(rl, ratelimit.LimitConfig{
		Limit:     100,
		Window:    time.Minute,
		Algorithm: ratelimit.AlgorithmSlidingWindow,
	}, ratelimit.ByIP)

	mux.Handle("/api/", rateLimitMiddleware(apiHandler))

	// Workflow status endpoint
	mux.HandleFunc("/workflows/", func(w http.ResponseWriter, r *http.Request) {
		id := r.URL.Path[len("/workflows/"):]
		inst, err := wfEngine.Get(r.Context(), id)
		if err != nil {
			http.Error(w, err.Error(), http.StatusNotFound)
			return
		}
		fmt.Fprintf(w, "workflow %s status: %s\n", inst.ID, inst.Status)
	})

	srv := &http.Server{
		Addr:         getEnv("HTTP_ADDR", ":8080"),
		Handler:      mux,
		ReadTimeout:  15 * time.Second,
		WriteTimeout: 15 * time.Second,
		IdleTimeout:  60 * time.Second,
	}

	go func() {
		logger.Info("HTTP server listening", common.String("addr", srv.Addr))
		if err := srv.ListenAndServe(); err != nil && err != http.ErrServerClosed {
			logger.Fatal("HTTP server error", common.Error(err))
		}
	}()

	// Wait for shutdown signal
	<-ctx.Done()
	logger.Info("shutting down gracefully…")

	shutdownCtx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	if err := srv.Shutdown(shutdownCtx); err != nil {
		logger.Error("HTTP server shutdown error", common.Error(err))
	}
	logger.Info("goodbye 👋")
}

// ──────────────────────────────────────────────────────────────
// SEED FEATURE FLAGS
// ──────────────────────────────────────────────────────────────

func seedFeatureFlags(ctx context.Context, mgr *featureflag.Manager, logger common.Logger) {
	flags := []*featureflag.Flag{
		// Boolean flag: 20% rollout of new checkout flow
		featureflag.NewFlag("new-checkout-flow").
			WithDescription("New streamlined checkout UI (20% rollout)").
			WithBoolVariants(20).
			WithTargetingRule("beta-users", "on", 1,
				featureflag.Cond("beta", featureflag.OpEquals, true),
			).
			WithTargetingRule("enterprise-plan", "on", 2,
				featureflag.Cond("plan", featureflag.OpEquals, "enterprise"),
			).
			Build(),

		// Integer flag: max items in cart
		featureflag.NewFlag("max-cart-items").
			WithDescription("Maximum items in shopping cart").
			WithType(featureflag.FlagTypeInt).
			WithVariant("default", 50, 0).
			WithVariant("enterprise", 500, 0).
			WithDefaultVariant("default").
			WithTargetingRule("enterprise-override", "enterprise", 1,
				featureflag.Cond("plan", featureflag.OpEquals, "enterprise"),
			).
			Build(),

		// A/B test: button color
		featureflag.NewFlag("checkout-button-color").
			WithDescription("A/B test checkout button color").
			WithType(featureflag.FlagTypeString).
			WithVariant("blue", "#0066FF", 50).
			WithVariant("green", "#00CC66", 50).
			WithDefaultVariant("blue").
			Build(),
	}

	for _, f := range flags {
		if err := mgr.SetFlag(ctx, f); err != nil {
			logger.Warn("seed flag failed", common.String("key", f.Key), common.Error(err))
		}
	}
	logger.Info("feature flags seeded", common.Int("count", len(flags)))
}

// ──────────────────────────────────────────────────────────────
// SETUP POLICIES
// ──────────────────────────────────────────────────────────────

func setupPolicies(ctx context.Context, store policy.PolicyStore, logger common.Logger) {
	// Define roles
	viewerRole := policy.NewRole("viewer", "Viewer").
		Can(policy.ActionRead, "*").
		Can(policy.ActionList, "*").
		Build()

	editorRole := policy.NewRole("editor", "Editor").
		InheritFrom("viewer").
		Can(policy.ActionWrite, "document").
		Can(policy.ActionCreate, "document").
		Build()

	adminRole := policy.NewRole("admin", "Administrator").
		InheritFrom("editor").
		CanAll("*").
		Build()

	for _, r := range []*policy.Role{viewerRole, editorRole, adminRole} {
		if err := store.SetRole(ctx, r); err != nil {
			logger.Warn("set role failed", common.Error(err))
		}
	}

	// ABAC policy: owner can always write/delete their own resources
	ownerPolicy := policy.NewPolicy("owner-policy", "Owner Access").
		WithDescription("Resource owners can modify their own resources").
		AddRule(
			policy.NewRule("owner-write", policy.EffectAllow, 10).
				ForActions(policy.ActionWrite, policy.ActionDelete).
				ForSubjectTypes("user").
				ForResourceTypes("document", "profile", "project").
				WithCondition("owner_match", nil).
				Build(),
		).
		Build()

	// ABAC policy: deny access outside business hours for external users
	businessHoursPolicy := policy.NewPolicy("business-hours-policy", "Business Hours").
		AddRule(
			policy.NewRule("deny-after-hours", policy.EffectDeny, 5).
				ForActions(policy.ActionWrite, policy.ActionDelete).
				ForSubjectTypes("external_api").
				ForResourceTypes("*").
				WithCondition("time_range", map[string]any{
					"start": "09:00",
					"end":   "18:00",
				}).
				Build(),
		).
		Build()

	for _, p := range []*policy.Policy{ownerPolicy, businessHoursPolicy} {
		if err := store.SetPolicy(ctx, p); err != nil {
			logger.Warn("set policy failed", common.Error(err))
		}
	}

	logger.Info("policies seeded")
}

// ──────────────────────────────────────────────────────────────
// BUILD ORDER WORKFLOW (Saga)
// ──────────────────────────────────────────────────────────────

func buildOrderWorkflow() *workflow.WorkflowDef {
	return workflow.NewWorkflow("order-processing").
		WithVersion("2.1").
		WithDescription("E-commerce order processing saga").
		WithTimeout(5 * time.Minute).
		AddStep(
			workflow.NewStep("validate-order", "Validate Order", func(ctx *workflow.StepContext) (any, error) {
				ctx.Logger.Info("validating order",
					common.Any("input", ctx.Input))
				// Validate business rules
				amount, _ := ctx.Input["amount"].(int)
				if amount <= 0 {
					return nil, fmt.Errorf("invalid order amount: %d", amount)
				}
				return map[string]any{"valid": true, "validated_at": time.Now()}, nil
			}).
			WithTimeout(30*time.Second).
			WithRetry(3, 500*time.Millisecond).
			Build(),
		).
		AddStep(
			workflow.NewStep("reserve-inventory", "Reserve Inventory", func(ctx *workflow.StepContext) (any, error) {
				ctx.Logger.Info("reserving inventory")
				// Call inventory service (in real code, use the service mesh client)
				time.Sleep(50 * time.Millisecond)
				return map[string]any{"reservation_id": "rsv-" + ctx.WorkflowID[:8]}, nil
			}).
			DependsOn("validate-order").
			WithTimeout(60*time.Second).
			WithRetry(3, 1*time.Second).
			WithCompensation(func(ctx *workflow.StepContext, output any) error {
				ctx.Logger.Info("compensating: releasing inventory reservation")
				// Release reservation
				return nil
			}).
			Build(),
		).
		AddStep(
			workflow.NewStep("charge-payment", "Charge Payment", func(ctx *workflow.StepContext) (any, error) {
				ctx.Logger.Info("charging payment",
					common.Any("amount", ctx.Input["amount"]))
				time.Sleep(100 * time.Millisecond)
				return map[string]any{
					"charge_id": "ch-" + ctx.WorkflowID[:8],
					"status":    "succeeded",
				}, nil
			}).
			DependsOn("reserve-inventory").
			WithTimeout(120*time.Second).
			WithRetry(2, 2*time.Second).
			WithCompensation(func(ctx *workflow.StepContext, output any) error {
				ctx.Logger.Info("compensating: refunding payment")
				// Issue refund
				return nil
			}).
			Build(),
		).
		AddStep(
			workflow.NewStep("send-confirmation", "Send Confirmation Email", func(ctx *workflow.StepContext) (any, error) {
				ctx.Logger.Info("sending order confirmation",
					common.String("customer", fmt.Sprintf("%v", ctx.Input["customer"])))
				return map[string]any{"email_id": "email-" + ctx.WorkflowID[:8]}, nil
			}).
			DependsOn("charge-payment").
			WithTimeout(30*time.Second).
			WithRetry(5, 500*time.Millisecond). // Email can be retried more
			Build(),
		).
		AddStep(
			workflow.NewStep("update-analytics", "Update Analytics", func(ctx *workflow.StepContext) (any, error) {
				ctx.Logger.Info("updating analytics")
				return nil, nil
			}).
			DependsOn("charge-payment"). // Can run in parallel with email
			WithTimeout(10*time.Second).
			Build(),
		).
		Build()
}

// ──────────────────────────────────────────────────────────────
// API HANDLER (ties all modules together in request path)
// ──────────────────────────────────────────────────────────────

func buildAPIHandler(
	ff *featureflag.Manager,
	engine *policy.Engine,
	rl *ratelimit.RedisLimiter,
	mesh *servicemesh.Mesh,
	locker *distlock.RedisLocker,
	logger common.Logger,
) http.Handler {
	mux := http.NewServeMux()

	// GET /api/v1/products — example protected endpoint
	mux.HandleFunc("/api/v1/products", func(w http.ResponseWriter, r *http.Request) {
		// Feature flag: new product listing UI
		ectx := &featureflag.EvaluationContext{
			UserID: r.Header.Get("X-User-ID"),
		}
		useNewUI := ff.IsEnabled(r.Context(), "new-checkout-flow", ectx)

		// Policy check
		req := policy.Request{
			Subject:  policy.Subject{ID: r.Header.Get("X-User-ID"), Type: "user", Roles: []string{"viewer"}},
			Action:   policy.ActionList,
			Resource: policy.Resource{Type: "product"},
		}
		decision, _ := engine.Authorize(r.Context(), req)
		if !decision.IsAllowed() {
			http.Error(w, "Forbidden", http.StatusForbidden)
			return
		}

		w.Header().Set("Content-Type", "application/json")
		fmt.Fprintf(w, `{"products":[],"new_ui":%v,"allowed":true}`, useNewUI)
	})

	// POST /api/v1/orders — order with distributed lock
	mux.HandleFunc("/api/v1/orders", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.Error(w, "Method Not Allowed", http.StatusMethodNotAllowed)
			return
		}

		userID := r.Header.Get("X-User-ID")
		orderID := fmt.Sprintf("order-%d", time.Now().UnixNano())

		// Acquire distributed lock to prevent duplicate orders
		err := distlock.WithLock(r.Context(), locker, "user-order:"+userID,
			func(ctx context.Context, token int64) error {
				logger.Info("processing order",
					common.String("order_id", orderID),
					common.Int64("fencing_token", token))
				// Process order...
				return nil
			},
			distlock.WithTTL(10*time.Second),
			distlock.WithMaxRetries(1),
		)
		if err != nil {
			http.Error(w, "Order processing conflict: "+err.Error(), http.StatusConflict)
			return
		}

		w.Header().Set("Content-Type", "application/json")
		fmt.Fprintf(w, `{"order_id":%q,"status":"created"}`, orderID)
	})

	// GET /api/v1/health/mesh
	mux.HandleFunc("/api/v1/health/mesh", func(w http.ResponseWriter, r *http.Request) {
		results := mesh.HealthCheck(r.Context())
		w.Header().Set("Content-Type", "application/json")
		for svc, result := range results {
			fmt.Fprintf(w, "%s: %s\n", svc, result.Status)
		}
	})

	return mux
}

// ──────────────────────────────────────────────────────────────
// HEALTH CHECKERS
// ──────────────────────────────────────────────────────────────

type redisHealthChecker struct {
	client *redis.Client
}

func (r *redisHealthChecker) HealthCheck(ctx context.Context) common.HealthResult {
	if err := r.client.Ping(ctx).Err(); err != nil {
		return common.HealthResult{Status: common.HealthStatusDown, Message: err.Error()}
	}
	return common.HealthResult{Status: common.HealthStatusUp}
}

type meshHealthChecker struct {
	mesh *servicemesh.Mesh
}

func (m *meshHealthChecker) HealthCheck(ctx context.Context) common.HealthResult {
	results := m.mesh.HealthCheck(ctx)
	for _, r := range results {
		if r.Status == common.HealthStatusDown {
			return common.HealthResult{Status: common.HealthStatusDegraded,
				Message: "one or more upstream services degraded"}
		}
	}
	return common.HealthResult{Status: common.HealthStatusUp}
}

// ──────────────────────────────────────────────────────────────
// UTIL
// ──────────────────────────────────────────────────────────────

func getEnv(key, fallback string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return fallback
}
