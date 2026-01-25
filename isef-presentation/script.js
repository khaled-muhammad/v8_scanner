document.addEventListener('DOMContentLoaded', () => {
    const slides = document.querySelectorAll('.slide');
    const prevBtn = document.getElementById('prev-btn');
    const nextBtn = document.getElementById('next-btn');
    const progressBar = document.getElementById('progress');
    const currentIndicator = document.getElementById('current-slide');
    const totalIndicator = document.getElementById('total-slides');

    let currentSlide = 0;
    const totalSlides = slides.length;

    totalIndicator.textContent = totalSlides;

    function updatePresentation() {
        slides.forEach((slide, index) => {
            slide.classList.toggle('active', index === currentSlide);
        });

        // Update indicators
        currentIndicator.textContent = currentSlide + 1;

        // Update progress bar
        const progressPercent = ((currentSlide + 1) / totalSlides) * 100;
        progressBar.style.width = `${progressPercent}%`;

        // Button states
        prevBtn.style.opacity = currentSlide === 0 ? '0.3' : '1';
        prevBtn.style.pointerEvents = currentSlide === 0 ? 'none' : 'all';
        nextBtn.style.opacity = currentSlide === totalSlides - 1 ? '0.3' : '1';
        nextBtn.style.pointerEvents = currentSlide === totalSlides - 1 ? 'none' : 'all';
    }

    nextBtn.addEventListener('click', () => {
        if (currentSlide < totalSlides - 1) {
            currentSlide++;
            updatePresentation();
        }
    });

    prevBtn.addEventListener('click', () => {
        if (currentSlide > 0) {
            currentSlide--;
            updatePresentation();
        }
    });

    // Keyboard navigation
    document.addEventListener('keydown', (e) => {
        if (e.key === 'ArrowRight' || e.key === ' ' || e.key === 'Enter') {
            e.preventDefault();
            if (currentSlide < totalSlides - 1) {
                currentSlide++;
                updatePresentation();
            }
        } else if (e.key === 'ArrowLeft') {
            e.preventDefault();
            if (currentSlide > 0) {
                currentSlide--;
                updatePresentation();
            }
        } else if (e.key === 'Home') {
            e.preventDefault();
            currentSlide = 0;
            updatePresentation();
        } else if (e.key === 'End') {
            e.preventDefault();
            currentSlide = totalSlides - 1;
            updatePresentation();
        }
    });

    // Touch/swipe support for mobile
    let touchStartX = 0;
    let touchEndX = 0;

    document.addEventListener('touchstart', (e) => {
        touchStartX = e.changedTouches[0].screenX;
    });

    document.addEventListener('touchend', (e) => {
        touchEndX = e.changedTouches[0].screenX;
        handleSwipe();
    });

    function handleSwipe() {
        const swipeThreshold = 50;
        if (touchEndX < touchStartX - swipeThreshold) {
            // Swipe left - next slide
            if (currentSlide < totalSlides - 1) {
                currentSlide++;
                updatePresentation();
            }
        }
        if (touchEndX > touchStartX + swipeThreshold) {
            // Swipe right - previous slide
            if (currentSlide > 0) {
                currentSlide--;
                updatePresentation();
            }
        }
    }

    // Initial state
    updatePresentation();
    lucide.createIcons();

    // Fullscreen toggle (F key)
    document.addEventListener('keydown', (e) => {
        if (e.key === 'f' || e.key === 'F') {
            if (!document.fullscreenElement) {
                document.documentElement.requestFullscreen();
            } else {
                document.exitFullscreen();
            }
        }
    });
});
