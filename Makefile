CXX      = g++
CXXFLAGS = -std=c++17 -O2 -Wall -Wextra
TARGET   = analyzer
SRCS     = main.cpp hash_utils.cpp attacks.cpp entropy.cpp

.PHONY: all clean run

all: $(TARGET)

$(TARGET): $(SRCS)
	$(CXX) $(CXXFLAGS) -o $(TARGET) $(SRCS)
	@echo "Build successful → ./$(TARGET)"

clean:
	rm -f $(TARGET)

run: all
	./$(TARGET)
