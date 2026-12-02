FROM golang:1.26.5 AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
RUN CGO_ENABLED=0 go build -trimpath -o /stoop-metrics ./cmd/stoop-metrics

FROM gcr.io/distroless/static-debian12:nonroot
COPY --from=build /stoop-metrics /stoop-metrics
USER nonroot:nonroot
ENTRYPOINT ["/stoop-metrics"]
