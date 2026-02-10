# Stage 1: Build the application
# Using Go 1.25, the stable version for 2026
FROM golang:1.25-alpine AS builder

# Set the working directory
WORKDIR /app

# Copy the source code
COPY main.go .

# Compile the binary. 
# CGO_ENABLED=0 creates a statically linked binary for maximum portability.
RUN CGO_ENABLED=0 GOOS=linux go build -o hello-world main.go

# Stage 2: Final minimal image
FROM alpine:latest

# Set the working directory
WORKDIR /root/

# Copy only the compiled binary from the builder stage
COPY --from=builder /app/hello-world .

# Command to run the executable
CMD ["./hello-world"]
