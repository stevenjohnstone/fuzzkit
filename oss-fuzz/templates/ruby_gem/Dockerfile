# OSS-Fuzz template for a Ruby gem (pure Ruby or C extension).
# Copy this directory to google/oss-fuzz/projects/<your-gem>/ and replace OWNER/MY_GEM.
FROM gcr.io/oss-fuzz-base/base-builder-ruby

# Install any system headers required to build your gem's C extension:
# RUN apt-get update && apt-get install -y --no-install-recommends libxml2-dev && rm -rf /var/lib/apt/lists/*

RUN git clone --depth 1 https://github.com/OWNER/MY_GEM.git my_gem
WORKDIR my_gem
COPY build.sh $SRC/
