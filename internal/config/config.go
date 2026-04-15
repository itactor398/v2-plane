package config

type Config struct {
	Server struct {
		Listen        string
		PublicBaseURL string
	}
}

func Default() Config {
	var cfg Config
	cfg.Server.Listen = "127.0.0.1:9090"
	cfg.Server.PublicBaseURL = "http://127.0.0.1:9090"
	return cfg
}
