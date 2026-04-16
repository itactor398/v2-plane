package main

import (
	"context"
	"flag"
	"log"
	"os"
	"os/signal"
	"strings"
	"syscall"

	"v2-plane/internal/nodeagent"
)

func main() {
	var (
		apiBaseURL        = flag.String("api-base-url", envOrDefault("V2_PLAN_API_BASE_URL", "http://127.0.0.1:9090"), "v2-plan API base URL")
		nodeToken         = flag.String("node-token", os.Getenv("V2_PLAN_NODE_TOKEN"), "node API token")
		outputPath        = flag.String("output", envOrDefault("V2_PLAN_XRAY_CONFIG", "./data/node-agent/xray.json"), "path to generated xray config")
		pidPath           = flag.String("pid-file", envOrDefault("V2_PLAN_XRAY_PID", "./data/node-agent/xray.pid"), "path to xray pid file")
		accessLogPath     = flag.String("access-log-file", envOrDefault("V2_PLAN_XRAY_ACCESS_LOG", "./data/node-agent/access.log"), "path to xray access log file")
		accessCursorPath  = flag.String("access-cursor-file", envOrDefault("V2_PLAN_XRAY_ACCESS_CURSOR", "./data/node-agent/access.cursor"), "path to node-agent access log cursor file")
		errorLogPath      = flag.String("error-log-file", envOrDefault("V2_PLAN_XRAY_ERROR_LOG", "./data/node-agent/error.log"), "path to xray error log file")
		logLevel          = flag.String("log-level", envOrDefault("V2_PLAN_XRAY_LOG_LEVEL", "info"), "xray log level")
		xrayBinary        = flag.String("xray-binary", envOrDefault("V2_PLAN_XRAY_BINARY", "xray"), "xray binary path")
		xrayAPIAddress    = flag.String("xray-api-address", envOrDefault("V2_PLAN_XRAY_API_ADDRESS", "127.0.0.1:10085"), "xray stats api address or file://path for local fixtures")
		tlsCertFile       = flag.String("tls-cert-file", os.Getenv("V2_PLAN_TLS_CERT_FILE"), "local tls certificate file for inbound tls")
		tlsKeyFile        = flag.String("tls-key-file", os.Getenv("V2_PLAN_TLS_KEY_FILE"), "local tls key file for inbound tls")
		realityPrivateKey = flag.String("reality-private-key", os.Getenv("V2_PLAN_REALITY_PRIVATE_KEY"), "local reality private key")
		realityDest       = flag.String("reality-dest", os.Getenv("V2_PLAN_REALITY_DEST"), "local reality dest")
		realityServerName = flag.String("reality-server-names", os.Getenv("V2_PLAN_REALITY_SERVER_NAMES"), "comma-separated reality server names")
		mode              = flag.String("mode", "run", "run|once|stop")
		once              = flag.Bool("once", false, "sync once and exit")
	)
	flag.Parse()

	agent, err := nodeagent.New(nodeagent.Config{
		APIBaseURL:         *apiBaseURL,
		NodeToken:          *nodeToken,
		OutputPath:         *outputPath,
		PIDPath:            *pidPath,
		AccessLogPath:      *accessLogPath,
		AccessCursorPath:   *accessCursorPath,
		ErrorLogPath:       *errorLogPath,
		LogLevel:           *logLevel,
		XrayBinary:         *xrayBinary,
		XrayAPIAddress:     *xrayAPIAddress,
		TLSCertFile:        *tlsCertFile,
		TLSKeyFile:         *tlsKeyFile,
		RealityPrivateKey:  *realityPrivateKey,
		RealityDest:        *realityDest,
		RealityServerNames: splitCSV(*realityServerName),
	})
	if err != nil {
		log.Fatal(err)
	}

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	if *mode == "stop" {
		if err := agent.StopRuntime(); err != nil {
			log.Fatal(err)
		}
		return
	}

	if *once || *mode == "once" {
		if err := agent.SyncOnce(ctx); err != nil {
			log.Fatal(err)
		}
		return
	}

	if err := agent.Run(ctx); err != nil {
		log.Fatal(err)
	}
}

func envOrDefault(key, fallback string) string {
	value := strings.TrimSpace(os.Getenv(key))
	if value == "" {
		return fallback
	}
	return value
}

func splitCSV(value string) []string {
	value = strings.TrimSpace(value)
	if value == "" {
		return nil
	}
	parts := strings.Split(value, ",")
	out := make([]string, 0, len(parts))
	for _, part := range parts {
		part = strings.TrimSpace(part)
		if part != "" {
			out = append(out, part)
		}
	}
	return out
}
