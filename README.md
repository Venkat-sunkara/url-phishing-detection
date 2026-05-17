# URL Phishing Detection

This is a full-stack web application designed to detect phishing URLs using machine learning. It features a React-based frontend and a Python backend (FastAPI/Flask) that extracts heuristics from URLs to determine if they are legitimate or malicious.

## Features

- **Machine Learning Analysis**: Uses trained models to evaluate URLs based on various heuristics (length, special characters, suspicious patterns).
- **Responsive UI**: A modern, responsive user interface built with React and Vite.
- **Fast Backend Engine**: A Python backend handling real-time inference and feature extraction.

## Project Structure

- `frontend/`: Contains the React/Vite application.
- `backend/`: Contains the Python backend (FastAPI/Flask) and machine learning models.

## Prerequisites

- Node.js (v18+)
- Python (v3.8+)

## Setup Instructions

### 1. Backend Setup

Navigate to the `backend` directory, install the required dependencies, and start the backend server:

```bash
cd backend
pip install -r requirements.txt
python main.py
```
*(Optionally, train the machine learning models by running `python train_models.py` before starting the server).*

### 2. Frontend Setup

Open a new terminal, navigate to the `frontend` directory, install dependencies, and start the development server:

```bash
cd frontend
npm install
npm run dev
```

## Usage

1. Open your browser and navigate to the frontend URL (usually `http://localhost:5173`).
2. Enter a URL into the input field and submit.
3. The system will analyze the URL's features and return a prediction indicating whether it is safe or a phishing attempt.

## License

This project is open-source and available under the [MIT License](LICENSE).
